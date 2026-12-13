package tun

// ProxyEndpoint identifies one loopback SOCKS5 listener that the TUN router may use.
type ProxyEndpoint struct {
	ID   string `json:"id"`
	Host string `json:"host"`
	Port int    `json:"port"`
}
