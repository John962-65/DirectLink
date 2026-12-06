"""IGD test fixture executed only inside verify-m3-linux.py's private namespace."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socket
import sys
import threading
import xml.etree.ElementTree as ET


def serve(local, client, wan):
    service = "urn:schemas-upnp-org:service:WANIPConnection:1"
    mappings = {}
    state = Path("/tmp/igd-" + wan)
    def save():
        state.write_text(json.dumps(mappings))

    class Control(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, xml, code=200):
            data = xml.encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.reply(f"<root><device><serviceList><service><serviceType>{service}</serviceType>"
                       "<controlURL>/control</controlURL></service></serviceList></device></root>")

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            assert 0 < length < 2048 and self.client_address[0] == client
            doc = ET.fromstring(self.rfile.read(length))
            action = self.headers["SOAPAction"].strip('"').split("#")[1]
            args = {e.tag: e.text for e in doc.iter() if e.text}
            proto = args.get("NewProtocol")
            if proto:
                assert proto in ("TCP", "UDP") and args["NewExternalPort"] == "11010"
            if action == "GetExternalIPAddress":
                data = f"<NewExternalIPAddress>{wan}</NewExternalIPAddress>"
            elif action == "GetSpecificPortMappingEntry":
                if proto not in mappings:
                    self.reply("<Fault><errorCode>714</errorCode></Fault>", 500)
                    return
                data = "".join(f"<{k}>{v}</{k}>" for k, v in mappings[proto].items())
            elif action == "AddPortMapping":
                assert args["NewInternalClient"] == client and int(args["NewLeaseDuration"]) > 0
                mappings[proto] = {k: args[k] for k in ("NewPortMappingDescription", "NewInternalClient", "NewInternalPort")}
                save()
                data = ""
            elif action == "DeletePortMapping":
                del mappings[proto]
                save()
                data = ""
            else:
                raise ValueError("unexpected SOAP action")
            self.reply(f"<{action}Response>{data}</{action}Response>")

    server = HTTPServer((local, 0), Control)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp.bind(("", 1900))
        udp.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                       socket.inet_aton("239.255.255.250") + socket.inet_aton(local))
        while True:
            data, src = udp.recvfrom(2048)
            if src[0] == client and data.startswith(b"M-SEARCH "):
                udp.sendto(f"HTTP/1.1 200 OK\r\nLOCATION: http://{local}:{server.server_port}/root.xml\r\n\r\n".encode(), src)


if __name__ == "__main__":
    if Path(__file__) != Path("/mock-igd.py"):
        sys.exit("Run verify-m3-linux.py to create the test namespaces.")
    serve(*sys.argv[1:])

