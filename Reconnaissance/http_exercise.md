curl http://vu.lt

curl -v --head http://vu.lt

1. What information can HTTP response headers reveal about a web server and its underlying technologies?
IPv4: 158.129.159.160, port: 80, host name:  vu.lt, server architecture: Apache, TCP 1.1 

*host name is the client that is making the request*
*TCP (1.1 or 2) or UDP (3)*

2. How can you determine whether a website redirects HTTP requests to HTTPS?
when it says *HTTP/1.1 301 Moved Permanently* and *location: https://www.vu.lt/*

3. Can different HTTP request methods produce different responses for the same resource?
yes, using GET you have the body, using HEAD you have metadata, using POST you can submit data...

4. What can redirect chains reveal about a website's structure and configuration?
Shows which host is the canonical one, reveals a website's underlying architecture, security posture, traffic routing rules

5. How might changing request headers affect the server's response?
you can change language, for example.
curl -IL -H "Accept-Language: en-US,en;q=0.9" https://www.vu.lt/

6. What is the difference between HTTP HEAD and GET requests when inspecting a website?

7. How can you identify which HTTP methods a server supports?
OPTIONS request is to ask a server what communication options, HTTP methods, and cross-origin permissions are allowed for a specific URL

8. What publicly accessible files might reveal information about a website's structure?
Publicly accessible files like robots.txt, sitemap.xml, security.txt

9. What security-related information can be inferred from HTTP response headers?
Server / X-Powered-By / X-Generator, Via / X-Cache / CF-Ray / X-Amz-Cf-Id, if HTTPS is used, TLS protocol version (e.g., TLS 1.3 vs. deprecated TLS 1.1), cipher suites, and certificate issuer/expiration details. (some results may be stripped for security reasons)

10. How can you distinguish between an origin server and an intermediary such as a reverse proxy or CDN?

11. What information can be collected about TLS connections and certificates?
with curl -v

TLS Connection & Handshake Parameters, X.509 Certificate Metadata 

12. How can you measure and compare different stages of an HTTP request?
curl -L -s -o /dev/null -w "DNS: %{time_namelookup}s\nTCP: %{time_connect}s\nTLS: %{time_appconnect}s\nTTFB: %{time_starttransfer}s\nTotal: %{time_total}s\n" https://vu.lt

13. What are the limitations of identifying server technologies through HTTP responses?
administrators frequently strip or spoof identifying headers, and reverse proxies/CDNs mask the true backend infrastructure

14. How can automated HTTP requests be performed while minimising unnecessary traffic?
Use lightweight HTTP methods (HEAD), conditional requests (ETag/Last-Modified), compression, connection reuse, and rate limiting