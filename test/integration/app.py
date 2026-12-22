from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = (f"dev server in guest: Host={self.headers['Host']} "
                f"X-Forwarded-Proto={self.headers.get('X-Forwarded-Proto')}\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
HTTPServer(("127.0.0.1", 8000), H).serve_forever()
