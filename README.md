# P2P Wifi Ping Pong

A single static web page that connects two devices directly with WebRTC and
bounces a ping-pong ball between their screens. The ball's speed is driven by
the measured round-trip time, so a faster connection means a faster ball.

There is no backend. The only outside services are:

- **PeerJS cloud signalling server** (`0.peerjs.com`). It only passes the
  connection details between the two devices. Once they are connected it is no
  longer used.
- **Google STUN** (`stun.l.google.com`), in Auto and STUN modes. It tells
  each device its public address.
- **TURN relay**, in Auto and Relay modes, only if you add your own under
  "Custom TURN server". The free public relays (PeerJS's own, Metered Open
  Relay, freestun.net) no longer work. A free metered.ca account works.

## Using it

1. Open the page on device A (e.g. the laptop). It shows a QR code.
2. Scan the QR code with device B (e.g. a phone camera). The same page opens
   with `?join=<code>` and connects to device A.
3. When connected, the ball starts bouncing. The stats show the RTT, jitter and
   the **route** that was actually used.
4. Press **Copy logs** (or **Share logs** on a phone) and paste the result into
   the chat. Once the devices have connected, **Get other device's logs** pulls
   the other side's log over the P2P link, so one copy contains both.

## Test modes

Pick the mode on the **host** before scanning. The QR link carries the mode over.

| Mode | ICE servers | What it proves |
|------|-------------|----------------|
| Auto | STUN + TURN | What a normal PeerJS app does |
| Local only | none | Whether the two devices can talk directly on the wifi |
| STUN only | STUN | Direct LAN route plus the public "hairpin" route, no relay |
| Relay only | TURN, forced | Whether a relay works at all (not direct) |

**Reveal real local IPs** asks for mic permission. Once granted, Chrome stops
hiding local IPs behind random `.local` names. This helps when the `.local`
names can't be resolved on the network.

**Custom TURN server**: a free account at metered.ca gives you reliable TURN
details. They are stored in localStorage and can optionally be passed in the
QR link's `#` part, which is never sent to a server.

## Traffic and TURN quota

Relay traffic counts toward the TURN account's monthly limit, so the page
tracks and minimises it:

- **Live counters**: data sent/received (estimated on the wire, including
  encryption, acks, headers and keep-alives), the current rate, and whether the
  route uses a relay. Each device also keeps a running "relay this month" total
  (stored locally on that device). A traffic summary is logged every minute and
  on disconnect.
- **Minimising**: compact messages, no background pings, a minimum ball
  crossing time of 250ms, and a **Pause rally** button. The rally also pauses
  automatically when the page is hidden and after 3 minutes. After 10 minutes
  paused, or on **Disconnect** or closing the page, the connection closes
  (which releases the relay). Logs are gzipped before being sent between
  devices. Only one TURN URL per transport is used.
- Measured on a direct LAN route: about 480 B/s each way while rallying, and
  about 120 B/s while paused (Chrome's connection keep-alive checks). Over a
  relay the ball is slower because RTT is higher, so traffic is lower.

**Recommended relay setup**: put the TURN details only on the device with the
least restricted network (e.g. a phone), and leave "Include TURN details in the
QR link" unticked. The other device then reaches that relay directly, giving one
relay hop instead of two (about half the quota and a lower RTT). Relay traffic is
counted only on the device whose relay carries it, so the per-device totals
don't double count. In Relay-only mode, every device needs its own TURN details.

TURN details are stored only on the device (browser storage). When they arrive
through the QR link's `#` part, the page saves them and removes them from the
address bar. Logs show only the first 4 characters of the username and never
the credential. Never commit the details or paste them into a chat.

## Suggested test matrix (same home wifi)

1. Laptop (VPN **on**) ↔ phone: Auto, Local only, STUN only, Relay only
2. Laptop (VPN **off**) ↔ phone: Local only
3. Phone ↔ another phone/tablet: Local only (takes the work laptop out of the picture)
4. Repeat any failing one with **Reveal real local IPs** ticked on both devices

The version (top right) shows which build each log came from.

## Hosting

The site is static files in the repo root (`index.html`, `app.js`,
`style.css`). It is served with GitHub Pages from the `main` branch, `/ (root)`.

Run it locally with any static server, e.g. `npx serve .`.
WebRTC needs a secure context, so phones need the https GitHub Pages URL,
not a LAN `http://` address.
