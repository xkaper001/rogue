package runner

import (
	"context"
	"errors"
)

func (s *server) driveVPN(context.Context, *VPN, func(VPNState)) error {
	return errors.New("a VPN needs a Linux tools host")
}
