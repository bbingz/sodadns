# Third-Party Notices

SodaDNS bundles or links the following third-party open-source components inside its container images.

## OxiDNS (v1.7.1)

- **License**: GNU General Public License v3.0 or later (`GPL-3.0-or-later`)
- **Upstream repository**: https://github.com/svenshi/oxidns
- **Release source**: https://github.com/svenshi/oxidns/releases/tag/v1.7.1
- **Image license path**: `/usr/share/licenses/sodadns/oxidns-LICENSE`

## Unbound (1.26.2)

- **License**: BSD 3-Clause License (`BSD-3-Clause`)
- **Copyright**: Copyright (c) 2007, NLnet Labs. All rights reserved.
- **Upstream repository**: https://github.com/NLnetLabs/unbound
- **Release source**: https://nlnetlabs.nl/downloads/unbound/unbound-1.26.2.tar.gz
- **Image license path**: `/usr/share/licenses/sodadns/unbound-LICENSE`

## Go Standard Library (Go 1.27)

- **License**: BSD 3-Clause License (`BSD-3-Clause`)
- **Copyright**: Copyright (c) 2009 The Go Authors. All rights reserved.
- **Upstream repository**: https://go.googlesource.com/go
- **Usage**: Statically linked into `/usr/local/bin/sodadns`
- **Image license path**: `/usr/share/licenses/sodadns/go-LICENSE`

## Loyalsoldier/v2ray-rules-dat (`geosite.dat` and `geoip.dat` distribution)

- **License**: GNU General Public License v3.0 (`GPL-3.0`)
- **Upstream repository**: https://github.com/Loyalsoldier/v2ray-rules-dat
- **Image license path**: `/usr/share/licenses/sodadns/LICENSE` (GNU GPL v3.0)

## Loyalsoldier/geoip (`geoip.dat` IP dataset)

- **License**: Creative Commons Attribution-ShareAlike 4.0 International (`CC-BY-SA-4.0`, https://creativecommons.org/licenses/by-sa/4.0/)
- **Upstream repository**: https://github.com/Loyalsoldier/geoip
- **Attribution**: Includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com.

## IANA Root Zone Data (`root.hints`, `root.key`)

- **Sources**:
  - https://www.internic.net/domain/named.cache
  - https://data.iana.org/root-anchors/root-anchors.xml
- **Usage**: Root server hints and DNSSEC root trust anchor distributed by IANA/InterNIC for public Internet DNS resolution.

## Base Container Packages (Alpine Linux 3.22)

Runtime packages installed from Alpine Linux 3.22 (`ca-certificates`, `tzdata`, `libevent`, `openssl`, `expat`, `libcap-setcap`) remain licensed under their respective upstream open-source licenses as documented by Alpine Linux.
