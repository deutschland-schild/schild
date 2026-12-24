//go:build !release

package apptest

const ThreeWebsites = `{
	auto_https off
}

http://a.example:{port}, http://www.a.example:{port} {
	schild
	reverse_proxy {backend}
}

http://b.example:{port} {
	schild
	reverse_proxy {backend}
}

http://c.example:{port} {
	schild
	reverse_proxy {backend}
}
`

const TwoWebsites = `{
	auto_https off
}

http://a.example:{port}, http://www.a.example:{port} {
	schild
	reverse_proxy {backend}
}

http://b.example:{port} {
	schild
	reverse_proxy {backend}
}
`

const IngressCaddyfile = `{
	auto_https off
}

(schild) {
	schild
}

http://shop.example:{port}, http://www.shop.example:{port} {
	import schild
	@probes path /wp-login.php /xmlrpc.php
	respond @probes 404
	reverse_proxy {backend}
}

http://api.example:{port} {
	import schild
	reverse_proxy {backend}
}
`
