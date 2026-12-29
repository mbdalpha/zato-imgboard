package main

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
)

// ipList answers "is this address in any listed range" with one lookup per prefix length.
type ipList struct {
	set  map[netip.Prefix]struct{}
	bits map[int]bool // prefix lengths in use; IPv6 lengths are offset by 100
}

// loadIPs reads the Tor, VPN, datacentre and spam lists. A missing list is an error.
func loadIPs(dir string) (*ipList, error) {
	l := &ipList{map[netip.Prefix]struct{}{}, map[int]bool{}}
	for _, name := range []string{"ip-tor.txt", "ip-vpn.txt", "ip-datacenter.txt", "ip-spam4.txt", "ip-spam6.txt"} {
		lines, err := readList(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		n := 0
		for _, s := range lines {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				a, err := netip.ParseAddr(strings.TrimSpace(s))
				if err != nil {
					continue
				}
				b := 32
				if a.Is6() {
					b = 64 // one IPv6 customer usually holds a whole /64
				}
				p = netip.PrefixFrom(a, b)
			}
			p = p.Masked()
			l.set[p] = struct{}{}
			l.bits[key(p.Addr(), p.Bits())] = true
			n++
		}
		if n == 0 {
			return nil, fmt.Errorf("%s has no addresses in it", name)
		}
	}
	return l, nil
}

func key(a netip.Addr, bits int) int {
	if a.Is6() {
		return bits + 100
	}
	return bits
}

func (l *ipList) has(a netip.Addr) bool {
	if !a.IsValid() {
		return true // can't tell who it is, so no images
	}
	for b := 0; b <= a.BitLen(); b++ {
		if l.bits[key(a, b)] {
			p, _ := a.Prefix(b)
			if _, ok := l.set[p]; ok {
				return true
			}
		}
	}
	return false
}
