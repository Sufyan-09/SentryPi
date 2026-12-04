"""Isolation Forest, two backends (M08 / FR-13).

The blueprint says scikit-learn. On the Pi that pulls in numpy + scipy +
scikit-learn, roughly 120 MB of wheel and ~70 MB resident for the privilege of
fitting 500 rows of 5 features once a week per device.

So there are two backends behind one interface:

* ``sklearn``             used when the ``ml`` extra is installed (laptop dev, and on
                          the Pi if the RAM budget turns out to allow it),
* ``pure``                a ~120-line reference implementation with no dependencies
                          beyond the standard library, used on the appliance.

Both are the *same algorithm* (Liu, Ting & Zhou 2008): average path length over
randomised isolation trees, normalised by ``c(n)``. ``tests/unit/test_anomaly.py``
asserts the two agree on ranking, so the choice is a deployment decision rather than
a behavioural one.

Models are persisted as JSON plus a SHA-256 sidecar. ``load`` refuses a model whose
hash does not match, which is what T-AI-06 (corrupt model -> retrain) exercises.

**The envelope rule.** A tree can only split *between* values it has seen, so a point
far outside the training range takes the same root-to-leaf spine as a merely unusual
training point and scores deceptively low (with 60 rows every score lands in
0.48–0.60, so a 5000x volume spike scores below an ordinary day). The forest therefore
records the per-feature training envelope at ``fit`` time, and ``score`` promotes any
point that sits more than 5 % of the observed range outside it. A value the training
period literally never contained *is* the anomaly the product promises to detect —
and this way it fires on the bulb's 5 MB burst while the TV's own 5 MB day stays quiet.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

log = logging.getLogger(__name__)

FEATURE_NAMES = ("bytes_out", "bytes_in", "distinct_contacts", "dns_queries", "connections")


class AnomalyModel(Protocol):
    def fit(self, X: list[list[float]], **kwargs: Any) -> None: ...

    def score(self, X: list[list[float]]) -> list[float]: ...

    def to_dict(self) -> dict[str, Any]: ...

    @property
    def backend(self) -> str: ...


def harmonic(n: int) -> float:
    return math.log(n) + 0.5772156649 if n > 1 else 0.0


def average_path_length(n: int) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * harmonic(n - 1) - (2.0 * (n - 1) / n)


@dataclass
class _Node:
    feature: int = -1
    threshold: float = 0.0
    left: _Node | None = None
    right: _Node | None = None
    size: int = 0


@dataclass
class PurePythonIsolationForest:
    """Reference Isolation Forest. Deterministic given ``seed``."""

    n_estimators: int = 100
    max_samples: int = 256
    seed: int = 42
    _trees: list[_Node] = field(default_factory=list)
    _n_samples: int = 0
    _mins: list[float] | None = None
    _maxs: list[float] | None = None

    #: how far outside [min, max] (as a fraction of the range) a value must sit
    #: before the envelope rule promotes it above any in-range score.
    ENVELOPE_MARGIN = 0.05

    @property
    def backend(self) -> str:
        return "pure"

    # -- fitting -----------------------------------------------------------
    def fit(self, X: list[list[float]], **kwargs: Any) -> None:
        if not X:
            raise ValueError("cannot fit on an empty matrix")
        rng = random.Random(self.seed)
        n = len(X)
        self._n_samples = n
        dims = len(X[0])
        self._mins = [min(row[d] for row in X) for d in range(dims)]
        self._maxs = [max(row[d] for row in X) for d in range(dims)]
        sample_size = min(self.max_samples, n)
        depth_limit = max(1, int(math.ceil(math.log2(max(sample_size, 2)))))
        self._trees = []
        for _ in range(self.n_estimators):
            sample = [X[rng.randrange(n)] for _ in range(sample_size)]
            self._trees.append(self._build(sample, 0, depth_limit, rng))

    def _build(self, points: list[list[float]], depth: int, limit: int, rng: random.Random) -> _Node:
        if depth >= limit or len(points) <= 1:
            return _Node(size=len(points))
        dims = [
            d for d in range(len(points[0]))
            if min(p[d] for p in points) < max(p[d] for p in points)
        ]
        if not dims:
            return _Node(size=len(points))
        feature = rng.choice(dims)
        lo = min(p[feature] for p in points)
        hi = max(p[feature] for p in points)
        threshold = rng.uniform(lo, hi)
        left = [p for p in points if p[feature] < threshold]
        right = [p for p in points if p[feature] >= threshold]
        if not left or not right:  # degenerate split — treat as an external node
            return _Node(size=len(points))
        return _Node(
            feature=feature,
            threshold=threshold,
            left=self._build(left, depth + 1, limit, rng),
            right=self._build(right, depth + 1, limit, rng),
            size=len(points),
        )

    # -- scoring -----------------------------------------------------------
    def _path_length(self, point: list[float], node: _Node, depth: int = 0) -> float:
        if node.feature < 0:
            return depth + average_path_length(node.size)
        if point[node.feature] < node.threshold:
            return self._path_length(point, node.left or _Node(), depth + 1)
        return self._path_length(point, node.right or _Node(), depth + 1)

    def score(self, X: list[list[float]]) -> list[float]:
        """Anomaly score in ``[0, 1]``. >0.5 means "shorter path than average"."""
        if not self._trees:
            raise RuntimeError("model has not been fitted")
        norm = average_path_length(self._n_samples) or 1.0
        out = []
        for point in X:
            mean_depth = sum(self._path_length(point, tree) for tree in self._trees) / len(self._trees)
            score = 2.0 ** (-mean_depth / norm)
            out.append(max(score, self._envelope_score(point)))
        return out

    def _envelope_score(self, point: list[float]) -> float:
        """Promote values the training period never contained (see module docstring).

        Returns ``0.0`` for any point inside the envelope, so in-range behaviour is
        decided by the forest alone. Constant features (zero width) are skipped: a
        device that starts emitting one DNS query is not evidence enough on its own.
        """
        if not self._mins or not self._maxs:
            return 0.0
        exceed = 0.0
        for d, value in enumerate(point):
            lo, hi = self._mins[d], self._maxs[d]
            width = hi - lo
            if width <= 0:
                continue
            if value < lo:
                exceed = max(exceed, (lo - value) / width)
            elif value > hi:
                exceed = max(exceed, (value - hi) / width)
        if exceed <= self.ENVELOPE_MARGIN:
            return 0.0
        return min(0.99, 0.70 + 0.29 * min(1.0, exceed))

    # -- persistence -------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": "pure",
            "n_estimators": self.n_estimators,
            "max_samples": self.max_samples,
            "seed": self.seed,
            "n_samples": self._n_samples,
            "mins": self._mins,
            "maxs": self._maxs,
            "trees": [_dump_node(t) for t in self._trees],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PurePythonIsolationForest:
        model = cls(
            n_estimators=int(data.get("n_estimators", 100)),
            max_samples=int(data.get("max_samples", 256)),
            seed=int(data.get("seed", 42)),
        )
        model._n_samples = int(data.get("n_samples", 0))
        model._mins = data.get("mins")
        model._maxs = data.get("maxs")
        model._trees = [_load_node(t) for t in data.get("trees", [])]
        return model


def _dump_node(node: _Node) -> dict[str, Any]:
    return {
        "f": node.feature,
        "t": node.threshold,
        "s": node.size,
        "l": _dump_node(node.left) if node.left else None,
        "r": _dump_node(node.right) if node.right else None,
    }


def _load_node(data: dict[str, Any]) -> _Node:
    return _Node(
        feature=int(data["f"]),
        threshold=float(data["t"]),
        size=int(data["s"]),
        left=_load_node(data["l"]) if data.get("l") else None,
        right=_load_node(data["r"]) if data.get("r") else None,
    )


@dataclass
class SklearnIsolationForest:
    """scikit-learn backend — same algorithm, battle-tested numerics."""

    n_estimators: int = 100
    max_samples: int = 256
    contamination: float = 0.05
    seed: int = 42
    _model: Any = None

    @property
    def backend(self) -> str:
        return "sklearn"

    def fit(self, X: list[list[float]], **kwargs: Any) -> None:
        from sklearn.ensemble import IsolationForest  # noqa: PLC0415

        self._model = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=min(self.max_samples, len(X)),
            contamination=kwargs.get("contamination", self.contamination),
            random_state=self.seed,
            n_jobs=1,
        )
        self._model.fit(X)

    def score(self, X: list[list[float]]) -> list[float]:
        import numpy as np  # noqa: PLC0415

        if self._model is None:
            raise RuntimeError("model has not been fitted")
        raw = self._model.score_samples(np.asarray(X))
        # score_samples is roughly in [-0.5, 0.5]; map to the same [0,1] scale as the
        # pure implementation so thresholds stay portable between backends.
        return [float(min(max(0.5 - value, 0.0), 1.0)) for value in raw]

    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError(
            "the sklearn backend is not serialised; the appliance uses the pure backend"
        )


def build_model(backend: str = "auto", **kwargs: Any) -> AnomalyModel:
    """``auto`` prefers sklearn when installed, else the dependency-free backend."""
    if backend == "pure":
        return PurePythonIsolationForest(**kwargs)
    if backend == "sklearn":
        # Eagerly validate that scikit-learn is available so callers can catch
        # ImportError at construction time (rather than lazily inside fit()).
        try:
            from sklearn.ensemble import IsolationForest  # noqa: F401, PLC0415
        except ImportError as exc:
            raise ImportError(
                "scikit-learn is required for the sklearn anomaly backend; "
                "install it with 'pip install scikit-learn' or use backend='pure'/'auto'"
            ) from exc
        return SklearnIsolationForest(**kwargs)
    if backend == "auto":
        try:
            import sklearn  # noqa: F401, PLC0415

            log.debug("anomaly backend: sklearn")
            return SklearnIsolationForest(**kwargs)
        except ImportError:
            log.debug("anomaly backend: pure (scikit-learn not installed)")
            return PurePythonIsolationForest(**kwargs)
    raise ValueError(f"unknown anomaly backend: {backend!r}")


def save_model(model: AnomalyModel, path: Path) -> str:
    """Write ``<path>`` + ``<path>.sha256``. Returns the digest."""
    payload = json.dumps(model.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    path.with_suffix(path.suffix + ".sha256").write_text(digest, encoding="utf-8")
    return digest


def load_model(path: Path) -> tuple[AnomalyModel, str]:
    """Load and verify. Raises ``ValueError`` on a hash mismatch (T-AI-06)."""
    payload = path.read_bytes()
    sidecar = path.with_suffix(path.suffix + ".sha256")
    if not sidecar.exists():
        raise ValueError(f"model checksum sidecar missing: {sidecar}")
    expected = sidecar.read_text(encoding="utf-8").strip()
    actual = hashlib.sha256(payload).hexdigest()
    if actual != expected:
        raise ValueError(f"model checksum mismatch for {path.name}: {actual[:12]} != {expected[:12]}")
    data = json.loads(payload)
    if data.get("backend") != "pure":
        raise ValueError(f"unsupported persisted backend: {data.get('backend')}")
    return PurePythonIsolationForest.from_dict(data), actual
