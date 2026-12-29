# What is captured, what is counted, and what the times mean

The reference for the numbers in `GET /api/v1/capture` and the System tab, and for the
timestamps of devices.

## Packet counters

Counted since SentryPi started. One frame on the wire is one packet.

| Field (`source.…`) | Meaning |
|---|---|
| `received` | Frames that reached the capture socket, lost ones included. From the kernel, read once a second |
| `dropped_kernel` | Of those, lost because the ring buffer was full |
| `packets` | Frames SentryPi read from the ring |
| `malformed` | Too short or damaged to decode |
| `unsupported` | Valid, but not read: `unsupported_ipv6` + `unsupported_other` |
| `unsupported_ipv6`, `unsupported_ipv6_bytes` | IPv6 (EtherType `0x86DD`, VLAN-tagged included) |
| `unsupported_other` | Everything else, such as spanning tree or LLDP |
| `dropped_queue` | Decoded, then lost because SentryPi's own queue was full |
| `analysed`, `analysed_bytes` | IPv4 and ARP frames that reached the rules |
| `queued` | *Records* waiting for the next tick. A record can stand for many packets |
| `dropped` | `dropped_kernel` + `dropped_queue` |

They add up:

```
received = dropped_kernel + packets
packets  = malformed + unsupported + dropped_queue + analysed + (waiting for the next tick)
```

`received` can lag up to a second behind the others.

**IPv6 is not analysed.** No rule, baseline, traffic counter or map entry includes it, and a
device that speaks only IPv6 is not added to the list. A *known* device's `last_seen` does move
when it sends IPv6, because the frame carries its hardware address.

## Visibility

An open capture socket is not a view of the network. `source.visibility` reports what kind of
frames arrive:

* **`unicast_third_party`**: from one machine to another, neither of them this appliance. Only
  a bridge, a mirror port, a hub or a promiscuous virtual network delivers these.
* **`unicast_appliance`**: to or from this appliance. Every position delivers these.
* **`broadcast`**, **`multicast`**: delivered to everybody, so they prove nothing.

`visibility.state` looks back one hour:

| State | When |
|---|---|
| `third_party_visible` | At least 10 third-party unicast frames, and at least 5% of what other devices broadcast. It means *some* conversations are heard, not all |
| `limited` | After 10 minutes of listening: at least 30 broadcast or multicast frames from others, 10 of them not from the noisiest device, but no third-party unicast to match. Shown as a warning |
| `undetermined` | `reason`: `starting`, `quiet` (too little to judge) or `own_address_unknown` |
| `unavailable`, `simulated` | Capture is not running, or the traffic is scripted |

The verdict starts again when the interface fails and when the clock is set. A mirror port that
stops working is noticed after about an hour, because a quiet hour looks the same. SentryPi
sends nothing to find out, and cannot measure traffic that never arrives. `limited` can be wrong
where devices broadcast but truly never talk to each other or to the router.

## Device times

| Field | Meaning |
|---|---|
| `first_seen` | When the device was first heard. Never changed afterwards |
| `last_seen` | When the device itself last sent a frame. Frames sent *to* it do not count. Saved every 15 seconds, and on shutdown |

Packets carry the kernel's timestamp, which is the system clock. SentryPi's own clock is the
system clock too, so the two agree after a correction.

**When the clock goes back** (NTP after a boot with a wrong time, a restored virtual machine):

* `last_seen` and `first_seen` keep their values. `last_seen` moves again once the clock has
  passed the stored value. Until then it lies ahead of the clock and is shown as "0s ago". A
  value from a badly wrong clock therefore stays until real time reaches it; SentryPi cannot
  tell it from a correct one.
* Silent devices are not touched: only a frame moves `last_seen`.
* Above 30 seconds, the rules' counting windows, the visibility verdict and the 24-hour silence
  check start again. Kept, they would count the repeated time twice. Up to an hour of counting
  is lost, and attacks that span the change can go below a limit.
* Housekeeping (health, retention, training, feed and backup checks) goes on.
* An alert stamped in the future does not silence the same alert now.
* A rule's cooldown survives a restart: the engine looks up when it last alerted. A machine that
  starts with a clock that is behind can therefore hold a repeat back until the time is set.

**When the clock jumps ahead**, or the machine was suspended for more than 5 minutes, nobody
listened in between, so no device is reported as silent for that time.

## Device addresses

`ip` is learned from ARP, where a device names its own address. An IP packet proves less: a
router puts its hardware address on packets it passes on from other networks. So an IP packet's
source is used only for a device that has no address yet, never for a known router, and never if
another device has that address. ARP replaces it, unless another device used the claimed address
in the last 5 minutes.

The time of the ARP frame is stored with the address, and only a claim that is not older replaces
it. Frames can be processed out of order, so arrival says nothing, and neither does `last_seen`,
which any frame moves. Of two claims with the same time, the one that arrives last counts. When the
clock goes back, address times that lie ahead of it are forgotten and the next claim is believed.
Two active devices that swap addresses keep their old ones here until one is quiet for 5 minutes.

A router that answers ARP *for* other machines (proxy ARP) can still be
shown with one of their addresses.
