# Passkey limits behind a reverse proxy

The wallet uses the TCP peer address by default. One address has 60 passkey challenge requests per minute. A global ceiling of 1,024 unexpired challenges still applies across addresses. Machine requests use actor limits separately.

Set `WEB5_TRUSTED_PROXY_IP` to the exact IP address of a single reverse proxy as seen by the wallet. Keep the wallet port private. Only enable this setting if the proxy alone can originate traffic from that address. A shared NAT address, Docker host gateway shared with other callers, or loopback shared with untrusted processes is insufficient.

At the proxy, overwrite `X-Real-IP` on every request with the actual client socket address. Preserve the public host and the browser's Origin. For example, a dedicated NGINX TLS terminator for `wallet.example.org` with no upstream address rewriting can use the following location inside its server block.

```nginx
location / {
    proxy_set_header Host wallet.example.org;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_pass http://wallet:4180;
}
```

Set `WEB5_ORIGIN=https://wallet.example.org` on the app and replace the example upstream with a reachable private endpoint. Protect any hop crossing a trust boundary with authenticated TLS. Missing, malformed or multiple client addresses from the configured proxy cause HTTP 400 on challenge creation. The wallet ignores X-Forwarded-For and Forwarded. The address affects throttling only. A proxy address change can silently group clients together. Verify the configured source at deployment and repeat after network changes. Apply edge request limits separately, including protection against client IP rotation.
