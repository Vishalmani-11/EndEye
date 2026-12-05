package scope

import "net/netip"

var metadataAddrs = map[netip.Addr]struct{}{
	netip.MustParseAddr("169.254.169.254"): {},
	netip.MustParseAddr("169.254.170.2"):   {},
	netip.MustParseAddr("100.100.100.200"): {},
	netip.MustParseAddr("192.0.0.192"):     {},
	netip.MustParseAddr("fd00:ec2::254"):   {},
	netip.MustParseAddr("fe80::a9fe:a9fe"): {},
}

var metadataHosts = map[string]struct{}{
	"metadata":                 {},
	"instance-data":            {},
	"metadata.google.internal": {},
	"metadata.goog":            {},
	"metadata.azure.internal":  {},
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

var siteLocalPrefix = netip.MustParsePrefix("fec0::/10")

var alwaysBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

func isMetadataAddr(addr netip.Addr) bool {
	_, ok := metadataAddrs[addr]
	return ok
}

func isMetadataHost(host string) bool {
	_, ok := metadataHosts[host]
	return ok
}

func isCGNAT(addr netip.Addr) bool {
	return addr.Is4() && cgnatPrefix.Contains(addr)
}

func isDeprecatedSiteLocal(addr netip.Addr) bool {
	return addr.Is6() && siteLocalPrefix.Contains(addr)
}

func isAlwaysBlockedAddr(addr netip.Addr) bool {
	for _, prefix := range alwaysBlockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
