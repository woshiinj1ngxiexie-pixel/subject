
import asyncio
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    server = StdioServerParameters(
        command="python",
        args=["my_mcp_server/server.py"]
    )

    async with stdio_client(server) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            # 1. 列出文件
            result = await session.call_tool(
                "list_documents", {}
            )
            print("【文件列表】")
            print(result.content)

            # 2. 取得文件資訊
            result = await session.call_tool(
                "get_document_info",
                {"filename": "test.txt"}
            )ㄘㄨhㄑ
            print("\n【文件資訊】")
            print(result.content)

            # 3. 讀取文件內容
            result = await session.call_tool(
                "read_document",
                {"filename": "test.txt"}
            )
            print("\n【文件內容】")
            print(result.content)


asyncio.run(main())