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
