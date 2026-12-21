import asyncio
import os

from dotenv import load_dotenv
from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

# Loads SPLUNK_MCP_URL and SPLUNK_MCP_TOKEN (optional) from the .env file
load_dotenv()
URL = os.environ["SPLUNK_MCP_URL"]
TOKEN = os.environ.get("SPLUNK_MCP_TOKEN")

headers = {"Authorization": f"Bearer {TOKEN}"} if TOKEN else None


async def main():
    http_client = create_mcp_http_client(headers=headers)
    async with streamable_http_client(URL, http_client=http_client) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.list_tools()
            for tool in result.tools:
                print(f"- {tool.name}: {tool.description}")


asyncio.run(main())
