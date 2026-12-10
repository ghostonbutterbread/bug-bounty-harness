# Android ADB known traps

Read these before changing the emulator's ADB settings or the transport.

- **Never arm ADB authentication** (`ro.adb.secure=1`, including through a
  Magisk prop or root-hiding module) unless Hoster's `~/.android/adbkey.pub` is
  already in the emulator's `/data/misc/adb/adb_keys`. Only Abommie's key is
  injected at boot, so arming it locks Hoster out. Hoster has no SSH route to
  Abommie (port 22 times out on LAN and Tailscale), so recovery needs Ryushe on
  the Windows side.
- Do not run `adb tcpip` against this emulator. Its ADB endpoint is already
  published at the emulator console port plus one (`emulator-5554` → port 5555).
- `emulator-5554` and `127.0.0.1:5555` can be two transports to one device;
  select one rather than treating them as separate emulators.
- Do not bind port 5555 in WSL. Mirrored networking shares the Windows port
  space and the emulator owns it. Use a different relay port if a relay is ever
  required.
- Use literal `127.0.0.1`, not `localhost`, for WSL forwarding: only IPv4
  loopback reaches the Windows endpoint reliably.
- Tailscale Serve may work for other peers but is not the Hoster path while its
  Mullvad routing/firewall policy is active. Use `--tunnel`.
- Do not use `tailscale nc` as the health check. Use `adb` or a plain socket.
