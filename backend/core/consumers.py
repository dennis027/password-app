"""WebSocket channel for realtime events (vault changed, device approval requests,
security alerts, session revocation). The token is sent as the first message, never in
the URL, so it never shows up in proxy logs."""

import asyncio

from channels.db import database_sync_to_async
from channels.generic.websocket import AsyncJsonWebsocketConsumer


class EventsConsumer(AsyncJsonWebsocketConsumer):
    AUTH_TIMEOUT = 10

    async def connect(self):
        self.groups_joined = []
        await self.accept()
        self._timeout = asyncio.get_running_loop().call_later(self.AUTH_TIMEOUT, lambda: asyncio.ensure_future(self.close(code=4401)))

    async def receive_json(self, content, **kwargs):
        if self.groups_joined:
            if content.get("type") == "ping":
                await self.send_json({"type": "pong"})
            return
        if content.get("type") != "auth" or not isinstance(content.get("token"), str):
            await self.close(code=4401)
            return
        session = await self._resolve(content["token"])
        if session is None:
            await self.close(code=4401)
            return
        self._timeout.cancel()
        for group in (f"acct-{session.account_id}", f"sess-{session.id}"):
            await self.channel_layer.group_add(group, self.channel_name)
            self.groups_joined.append(group)
        await self.send_json({"type": "ready"})

    async def disconnect(self, code):
        for group in getattr(self, "groups_joined", []):
            await self.channel_layer.group_discard(group, self.channel_name)

    async def push(self, message):
        await self.send_json(message["event"])
        if message["event"].get("type") == "session.revoked":
            await self.close(code=4403)

    @database_sync_to_async
    def _resolve(self, token):
        from core.auth import session_for_access_token

        return session_for_access_token(token)
