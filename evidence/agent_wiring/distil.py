"""Print the tools offered, the MCP servers, each tool call and result, and the final answer from a stream-json record."""
import json, sys
for line in open(sys.argv[1], encoding="utf-8"):
    m = json.loads(line)
    if m.get("type") == "system" and m.get("subtype") == "init":
        print("model:", m.get("model"))
        print("tools offered:", sorted(m.get("tools", [])))
        print("mcp:", m.get("mcp_servers"))
    elif m.get("type") == "assistant":
        for c in m["message"]["content"]:
            if c.get("type") == "tool_use":
                print("CALL", c["name"], json.dumps(c["input"]))
    elif m.get("type") == "user":
        for c in m["message"]["content"]:
            if isinstance(c, dict) and c.get("type") == "tool_result":
                body = c["content"]
                text = body if isinstance(body, str) else "".join(x.get("text", "") for x in body)
                print("RESULT", text)
    elif m.get("type") == "result":
        print("FINAL", m.get("subtype"), "turns", m.get("num_turns"))
        print(m.get("result"))
