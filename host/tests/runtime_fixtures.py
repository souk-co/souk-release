"""Local OpenAI/Firecrawl wire fixtures."""

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


@contextmanager
def capture_server(sequence):
    evidence = {"model_requests": [], "web_requests": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, body):
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.path.startswith("/v1/chat/completions"):
                body = json.loads(raw)
                evidence["model_requests"].append(body)
                selected = sequence
                index = len(evidence["model_requests"]) - 1
                message = {"role": "assistant", "content": None}
                if index < len(selected) and selected[index] is not None:
                    call_id, name, args = selected[index]
                    message["tool_calls"] = [
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)},
                        }
                    ]
                else:
                    message["content"] = "Inspection and settlement attempt finished."
                self.respond(
                    {
                        "id": f"chatcmpl-{index}",
                        "object": "chat.completion",
                        "created": 1,
                        "model": body["model"],
                        "choices": [
                            {
                                "index": 0,
                                "message": message,
                                "finish_reason": "tool_calls"
                                if message.get("tool_calls")
                                else "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 100,
                            "completion_tokens": 40,
                            "total_tokens": 140,
                        },
                    }
                )
            elif self.path == "/scrape":
                evidence["web_requests"].append(json.loads(raw))
                self.respond(
                    {
                        "success": True,
                        "data": {
                            "markdown": "Synthetic lab COA: batch PEP-001, identity matches, purity 99.8%.",
                            "metadata": {
                                "statusCode": 200,
                                "title": "Lab COA",
                                "url": "https://example.com",
                                "contentType": "text/html",
                                "creditsUsed": 1,
                            },
                        },
                    }
                )
            elif self.path == "/401":
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.respond({})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", evidence
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
