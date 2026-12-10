//go:build !linux

package multiproxy

import (
	"context"
	"errors"
)

func (m *Manager) PrivateVPNHealth(ctx context.Context) error {
	return errors.New("OpenVPN tunnel health requires Linux")
}
