package main

import (
	"github.com/Aryagorjipour/surface/pkg/connectorclient"
)

func (a *app) refuseUnknownNetwork(origin string) bool {
	if a == nil || !a.refuseUnknown {
		return false
	}
	normalized, err := connectorclient.NormalizeOrigin(origin)
	if err != nil {
		return true
	}
	if a.base != "" {
		if local, err := connectorclient.NormalizeOrigin(a.base); err == nil && local == normalized {
			return false
		}
	}
	_, ok := a.allowedNetworks[normalized]
	return !ok
}
