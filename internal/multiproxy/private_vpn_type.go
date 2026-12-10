package multiproxy

import "encoding/json"

// IsPrivateOpenVPN chooses the OpenVPN control-plane health policy regardless of
// whether the particular VPN also permits Internet traffic.
func IsPrivateOpenVPN(raw string) bool {
	var p struct {
		Type string `json:"type"`
	}
	return json.Unmarshal([]byte(raw), &p) == nil && p.Type == "openvpn-client"
}
