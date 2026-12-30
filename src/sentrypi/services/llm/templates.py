"""M10 — the template fallback (FR-15 / NFR-08).

NFR-08 says the LLM is an enhancement, never a dependency. That promise is kept
here: every rule has a hand-written, human-reviewed sentence pattern, and the
dashboard shows it whenever the model is disabled, slow, or produces output that
fails validation.

The templates are also the *reference answer* the LLM is scored against — the
validator rejects any model output that drifts from the three-field structure the
templates guarantee.

Templates are deliberately silent about ports, MACs and CVEs in the headline
sentences; those go in the technical detail line, which is what the Layman view
strips out (FR-17).
"""

from __future__ import annotations

from typing import Any

from sentrypi.core.models import Alert

# rule_id -> (what happened, why it matters, what to do)
TEMPLATES: dict[str, tuple[str, str, str]] = {
    "SR-01": (
        "{device} sent about {mb:.0f} MB of data to the internet in one hour.",
        "That is a lot for one hour. It can be a backup or an upload that somebody started, or "
        "something on the device sending your files out.",
        "Ask whether anyone started a large upload, then review the apps installed on "
        "this device.",
    ),
    "SR-02": (
        "{device} downloaded about {mb:.0f} MB in one hour.",
        "A large download usually means a software update, but it can also be used to "
        "deliver unwanted software.",
        "Check for a pending update on this device. If nothing is updating, look at what "
        "it is running.",
    ),
    "SR-03": (
        "{device} suddenly sent {multiplier:.0f} times its usual amount of data.",
        "Sudden bursts from a quiet device are often a sign that it has started doing "
        "something new on its own.",
        "Compare this to what the device is meant to do, and check any recently installed "
        "apps or firmware.",
    ),
    "SR-04": (
        "{device} contacted a network port that remote-control software uses.",
        "This port is rarely used by ordinary home devices, and is common in malicious "
        "tools that let someone else operate a device.",
        "If you did not set this device up to be controlled remotely, disconnect it from "
        "the network and change its password.",
    ),
    "SR-05": (
        "A device that has not been reviewed joined your network: {device}.",
        "Anything you have not confirmed as yours is worth a moment's attention before "
        "you trust it.",
        "Open the device list and mark this device as known, or block it if you do not "
        "recognise it.",
    ),
    "SR-06": (
        "{device} made contact with the Tor anonymity network.",
        "Tor is used for legitimate privacy work and by people trying to hide their "
        "traffic, so it is worth confirming this is intentional.",
        "Confirm that someone in the house uses Tor. If not, check this device for "
        "unwanted software.",
    ),
    "SR-07": (
        "{device} contacted an address on the known-malicious list.",
        "This address has been reported for distributing unwanted software or taking "
        "orders from remote operators.",
        "Block this device from the network until you have checked it, then change its "
        "password.",
    ),
    "SR-08": (
        "{device} opened a lot of connections to the internet, and is not a device you "
        "have confirmed as yours.",
        "An unrecognised device reaching out this much may be part of someone else's "
        "network activity.",
        "Identify the device by its physical location, then confirm or block it.",
    ),
    "SR-09": (
        "{device} tried to reach more than 20 different addresses in five minutes.",
        "A device can do this when it looks for other machines that it can reach. Some network "
        "tools and apps do it too.",
        "Disconnect this device from the network and check it before reconnecting.",
    ),
    "SR-10": (
        "{device} asked the network to look up an unusually large number of names.",
        "Very high lookup volume can be a sign of tracking, or of hiding data inside "
        "lookup requests.",
        "Check whether this device is meant to be doing heavy network work; if not, "
        "review its software.",
    ),
    "SR-11": (
        "{device} looked up several unusually long internet names in a short time.",
        "Lookups like this can be used to smuggle information past a firewall. Some security "
        "and cloud services also use them.",
        "Disconnect the device and check for recently installed or updated software.",
    ),
    "SR-12": (
        "{device} contacted more than {contacts} different addresses in an hour.",
        "Reaching out to hundreds of distinct addresses is unusual for a home device and "
        "is typical of automated control traffic.",
        "Disconnect the device from the network while you investigate.",
    ),
    "SR-13": (
        "Something on the internet probed {device} across many ports.",
        "It can be someone looking for a way into this device. Many such probes are automatic and "
        "not aimed at you.",
        "Make sure this device has the latest firmware and is not using its factory "
        "password.",
    ),
    "SR-14": (
        "{device} used a protocol that sends information without encryption.",
        "Anything sent this way, including passwords, can be read by anyone else on the "
        "network.",
        "Turn off this old-style service on the device, or replace it with a modern "
        "alternative.",
    ),
    "SR-15": (
        "{device} tried to open a website on the threat blocklist.",
        "Addresses on this list are used for advertising tracking, scams or unwanted "
        "software downloads.",
        "If you did not intend to visit this site, no action is needed beyond watching "
        "whether it happens again.",
    ),
    "SR-16": (
        "{device} has not sent anything for a full day.",
        "A device that normally reports in and then goes quiet may be unplugged or may "
        "have stopped working.",
        "Check that the device is powered on and connected. If it is, this is only worth "
        "noting.",
    ),
    "SR-17": (
        "{device} sent {mb:.0f} MB overnight, between 1 AM and 4 AM.",
        "Home devices are usually idle overnight, so large transfers at this hour are "
        "worth explaining.",
        "Check whether a backup or update was scheduled; if not, look at what changed on "
        "this device.",
    ),
    "SR-18": (
        "{device} repeatedly tried connections that were refused.",
        "Repeated refused attempts usually mean the device is guessing at services that "
        "are not there.",
        "If this repeats, disconnect the device and check its software.",
    ),
    "SR-19": (
        "{device} opened new connections far faster than it normally does.",
        "A sudden jump in connection rate often means the device is doing something "
        "automated rather than something you asked for.",
        "Check what is running on this device right now.",
    ),
    "SR-20": (
        "Two different machines are claiming the same network address ({ip}).",
        "This can break your network, and it is also how traffic meant for one device "
        "gets redirected to another.",
        "If you added a device recently, disconnect it. Otherwise restart your router.",
    ),
    "SR-21": (
        "A new device joined your network overnight: {device}.",
        "Most homes do not add devices in the early hours, so this is worth checking.",
        "Review the device list and confirm whether you recognise this device.",
    ),
    "SR-22": (
        "{device} contacted more than 5 different internet addresses in an hour.",
        "A bulb or sensor normally talks to one or two services run by its maker, so extra "
        "addresses can mean someone else is using it.",
        "Restart the device and install its latest firmware. If this repeats, block it.",
    ),
    "SR-23": (
        "{device} connected to the file sharing of another device in your home.",
        "That is normal for a computer opening shared folders, but unwanted software also "
        "spreads between devices this way.",
        "If nobody was using shared files, disconnect this device and check it.",
    ),
    "SR-24": (
        "{device} sent a very large number of ping messages in one minute.",
        "Pings only check whether something is reachable, so a flood of them can slow down "
        "the network or be aimed at someone else.",
        "Check what is running on this device, and restart it if nobody started a network "
        "test.",
    ),
    "SR-25": (
        "{device} tried to send email directly to a mail server on the internet.",
        "Home devices normally send email through a mail provider, so this is a common sign "
        "of a device being used to send spam.",
        "Disconnect the device and check it for unwanted software.",
    ),
    "SR-26": (
        "{device} connected to the same internet address more than 500 times in an hour.",
        "Constant contact with one address can be how a device checks in with someone controlling "
        "it from outside. Some apps also do this to stay connected.",
        "Disconnect the device from the network while you investigate.",
    ),
    "SR-27": (
        "{device} opened a remote-login connection to another machine.",
        "Smart-home devices have no reason to log in to other computers, so something may be "
        "running on it that should not be.",
        "Disconnect the device, reset it, and set a new password before using it again.",
    ),
    "SR-28": (
        "{device} sent large bursts of data to many different addresses within a minute.",
        "A device can do this when it is made to take part in flooding other networks.",
        "Disconnect the device and install its latest firmware before reconnecting it.",
    ),
    "SR-29": (
        "{device} had more than 50 connections open at the same time.",
        "Some apps do this, such as file-sharing programs, but so does software working in "
        "the background without you knowing.",
        "Check what is running on this device right now.",
    ),
    "SR-30": (
        "{device} sent a message meant only for home networks out to the internet.",
        "These messages help devices find each other at home; sent outside, they reveal what "
        "you own or take part in flooding others.",
        "Turn off UPnP on this device if it has that setting, and install its latest "
        "firmware.",
    ),
    "SR-31": (
        "{device} was silent for more than 6 hours and then suddenly sent a lot of data.",
        "This is often a device waking up to sync, so it is only worth a quick look.",
        "If the device should not have been in use, look at its recent activity.",
    ),
    "SR-32": (
        "{device} looked up more than 30 different names in ten minutes.",
        "Busy web browsing does this too, but it can also be a way of hiding data inside name "
        "lookups.",
        "If nobody was browsing on this device, check what is running on it.",
    ),
    "IF-01": (
        "{device} is behaving differently from what SentryPi has learned about it.",
        "The traffic from this device does not match the pattern we learned over its "
        "first week on the network.",
        "Nothing is required right now — just take a look at the device's recent "
        "activity in its card.",
    ),
    "HEALTH-01": (
        "The device is running hot, at about {temp:.0f} degrees.",
        "Sustained heat makes the appliance slow down to protect itself, which can cause "
        "it to miss activity on your network.",
        "Check that the fan is turning and that the vents are not blocked.",
    ),
    "HEALTH-02": (
        "Storage is {pct:.0f}% full.",
        "Once the disk fills up, older records are removed to keep the appliance running.",
        "Nothing urgent. Consider lowering how many days of history you keep.",
    ),
    "OTA-01": (
        "An update was installed: version {version}.",
        "Updates carry security fixes and new detection rules.",
        "Nothing to do. The previous version is kept for seven days if you need it.",
    ),
    "SCAN-01": (
        "{device} is running software with a known security flaw on port {port}.",
        "A known flaw is the easiest way for someone to take over a device.",
        "Install the latest firmware for this device, or restrict it to a network you "
        "trust.",
    ),
}

GENERIC = (
    "{device} triggered a security check on your network.",
    "This activity did not match what is expected for a home device.",
    "Open the device card to see the details, and decide whether the activity was expected.",
)


def _humanise_bytes(value: float) -> float:
    """Templates speak in MB; evidence is in bytes."""
    return value / (1024 * 1024)


#: ``evidence["device_role"]`` of an alert about the SentryPi appliance itself.
APPLIANCE_ROLE = "monitoring_appliance"
APPLIANCE_ADVICE = (
    "This device is SentryPi itself. It contacts the internet for its own updates, threat "
    "lists and notifications, so some traffic is expected.",
    "In Professional mode, compare the destinations with what SentryPi is set up to use. If "
    "you do not recognise them, take the appliance off the network and check it.",
)


#: SR-20 when an address only changed hands, which is also what a router does with old leases.
ADDRESS_CHANGED_HANDS = (
    "A network address ({ip}) passed from one device to another.",
    "Routers hand an address on when a device has left, so this is usually harmless. SentryPi "
    "cannot see from this alone whether the first device gave it up.",
    "Nothing, if a device joined or left recently. SentryPi warns you again, more urgently, if it "
    "hears both devices using the address.",
)


def render_template(alert: Alert) -> str:
    """Produce the three-field plain-English card for an alert."""
    what, why, action = TEMPLATES.get(alert.rule_id or "", GENERIC)
    if alert.rule_id == "SR-20" and (alert.evidence or {}).get("evidence_strength") == "weak":
        what, why, action = ADDRESS_CHANGED_HANDS
    if (alert.evidence or {}).get("device_role") == APPLIANCE_ROLE:
        why, action = APPLIANCE_ADVICE
    ctx = _context(alert)
    try:
        what_text = what.format(**ctx)
        why_text = why.format(**ctx)
        action_text = action.format(**ctx)
    except (KeyError, TypeError, ValueError):
        what_text = GENERIC[0].format(device=ctx.get("device", "A device"))
        why_text = GENERIC[1]
        action_text = GENERIC[2]
    return "\n".join(
        (
            f"WHAT HAPPENED: {what_text}",
            f"WHY IT MATTERS: {why_text}",
            f"WHAT TO DO: {action_text}",
            f"Technical detail: {_technical(alert)}",
        )
    )


def _context(alert: Alert) -> dict[str, Any]:
    evidence = alert.evidence or {}
    observed = float(evidence.get("observed", 0) or 0)
    return {
        "device": alert.device_name or "A device on your network",
        "mb": _humanise_bytes(observed),
        "multiplier": float(evidence.get("multiplier", 10) or 10),
        "contacts": int(observed) if alert.rule_id in {"SR-12"} else 500,
        "ip": str(evidence.get("ip", evidence.get("distinct", "an address"))),
        "port": evidence.get("port", evidence.get("dest_port", "?")),
        "pct": float(evidence.get("disk_used_pct", observed) or 0),
        "temp": float(evidence.get("cpu_temp_c", observed) or 0),
        "version": evidence.get("version", "unknown"),
    }


def _technical(alert: Alert) -> str:
    """The line the Layman view strips (FR-17)."""
    parts = []
    if alert.rule_id:
        parts.append(f"rule {alert.rule_id}")
    if alert.device_id:
        parts.append(f"device {alert.device_id}")
    for key, value in sorted((alert.evidence or {}).items()):
        if key in {"samples", "matched"}:
            continue
        parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else "no additional detail"
