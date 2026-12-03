#!/usr/bin/env python3
"""Owned test service with an explicit identity; no filesystem content served."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--server',choices=('h3','h4','h8'),required=True)
    parser.add_argument('--bind',required=True)
    parser.add_argument('--port',type=int,required=True)
    args=parser.parse_args()
    payload=(json.dumps({'server':args.server})+'\n').encode()
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(payload)))
            self.send_header('Connection','close')
            self.end_headers()
            self.wfile.write(payload)
        def log_message(self,*args):
            pass
    ThreadingHTTPServer((args.bind,args.port),Handler).serve_forever()


if __name__=='__main__':main()
