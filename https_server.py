import http.server
import ssl

# Run this from ~/webserver directory after generating cert.pem and key.pem
# Generate cert: openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=192.168.100.1"

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('cert.pem', 'key.pem')

srv = http.server.HTTPServer(('', 443), http.server.SimpleHTTPRequestHandler)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)

print("HTTPS server running on port 443...")
print("Test with: curl -k https://192.168.100.1/")
srv.serve_forever()
