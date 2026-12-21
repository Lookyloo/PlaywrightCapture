"""Programmatic operations on the worker's existing Playwright page."""
from __future__ import annotations

import asyncio

from collections.abc import Awaitable, Callable
from base64 import b64decode
from urllib.parse import unquote_to_bytes, urldefrag

from lookyloo_models import InteractiveAction, InteractiveBatch
from lookyloo_models.interactive import (Click, ElementCommand, Fill, GetAttribute,
                                         Goto, PageCommand, Press, WaitForURL)
from playwright.async_api import Error as BrowserError, Frame, Locator, Page, Request
from playwright.async_api import TimeoutError as BrowserTimeout

ActionResult = str | bytes | None


class BatchError(Exception):
    """The first failed command follows the successfully completed results."""

    def __init__(self, message: str, results: list[ActionResult], *, timed_out: bool = False):
        super().__init__(message)
        self.results = results
        self.failed_index = len(results)
        self.timed_out = timed_out


class PageActions:
    def __init__(self, page: Page, validate_url: Callable[[str], Awaitable[None]]) -> None:
        self.page = page
        self.validate_url = validate_url
        # This index belongs to the current document. None marks a completed failure.
        self.images: dict[str, bytes | None] = {}
        self._image_changed = asyncio.Event()
        self.generation = 0
        self.snapshots: dict[str, tuple[int, list[float]]] = {}
        page.on('framenavigated', self._navigation)
        page.on('requestfailed', self._request_failed)

    def _navigation(self, frame: Frame) -> None:
        if frame == self.page.main_frame:
            self.generation += 1
            self.images.clear()
            self._image_changed.set()

    def _request_failed(self, request: Request) -> None:
        # Network errors never produce the requestfinished event.
        if request.resource_type == 'image':
            self.record_image(request, None)

    def record_image(self, request: Request, body: bytes | None) -> None:
        # All redirect aliases refer to the same body read by Capture.
        current: Request | None = request
        while current:
            self.images[urldefrag(current.url).url] = body
            current = current.redirected_from
        self._image_changed.set()

    async def _image(self, element: Locator) -> bytes:
        await element.scroll_into_view_if_needed()
        src: str = await element.evaluate('el => el.currentSrc || el.src')
        if not src:
            raise ValueError('Expected an image with a source')
        if src.startswith('data:image/'):
            header, data = src.split(',', 1)
            raw = unquote_to_bytes(data)
            return b64decode(raw, validate=True) if header.endswith(';base64') else raw
        url = urldefrag(src).url
        # A preceding goto can finish at DOMContentLoaded before the image has loaded.
        # Wait only within the enclosing action deadline, without fetching the URL again.
        generation = self.generation
        while url not in self.images and url.startswith(('http://', 'https://')):
            self._image_changed.clear()
            await self._image_changed.wait()
            if generation != self.generation:
                raise ValueError('Document changed while waiting for the image')
        body = self.images.get(url)
        if body is None:
            raise ValueError('Image response unavailable. Try screenshot_element instead.')
        return body

    async def _geometry(self, element: Locator) -> tuple[int, list[float]]:
        # Element screenshots include borders. Playwright click offsets start
        # at the padding edge. Read CSS pixels on the live page, even with JS off.
        values = await element.evaluate("""el => {
            const r = el.getBoundingClientRect();
            const style = getComputedStyle(el);
            return [r.width, r.height, parseFloat(style.borderLeftWidth),
                    parseFloat(style.borderTopWidth), parseFloat(style.borderRightWidth),
                    parseFloat(style.borderBottomWidth), el.offsetWidth, el.offsetHeight];
        }""")
        return self.generation, values

    async def _click(self, command: Click) -> None:
        if command.x is None or command.y is None:
            assert command.selector
            await self.page.locator(command.selector).click()
            return
        x, y = command.x, command.y
        if not command.selector:
            width, height = await self.page.evaluate('() => [innerWidth, innerHeight]')
            if x >= width or y >= height:
                raise ValueError('Click outside the viewport')
            await self.page.mouse.click(x, y)
            return
        target = self.page.locator(command.selector)
        await target.scroll_into_view_if_needed()
        geometry = await self._geometry(target)
        if self.snapshots.get(command.selector, geometry) != geometry:
            raise ValueError('Element dimensions or document changed. Take a new screenshot.')
        width, height, left, top, right, bottom, layout_w, layout_h = geometry[1]
        if layout_w and (abs(layout_w - width) > .5 or abs(layout_h - height) > .5):
            raise ValueError('Transformed elements do not support position clicks')
        if not (left <= x < width - right and top <= y < height - bottom):
            raise ValueError('Click outside the element or on its border')
        await target.click(position={'x': x - left, 'y': y - top})

    async def execute_batch(self, batch: InteractiveBatch, *, remaining: float | None = None) -> list[ActionResult]:
        """Run in order on this page. The caller serializes access across batches."""
        budget = batch.deadline_ms / 1000
        if remaining is not None:
            budget = min(budget, remaining)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + budget
        results: list[ActionResult] = []
        for command in batch.commands:
            duration = min(command.timeout_ms / 1000, deadline - loop.time())
            if duration <= 0:
                raise BatchError('Batch timed out', results, timed_out=True)
            # Bound driver operations too. Cancelling a coroutine alone can leave a pending click.
            timeout_ms = max(1, int(duration * 1000))
            self.page.set_default_timeout(timeout_ms)
            try:
                async with asyncio.timeout(duration):
                    results.append(await self._run(command, timeout_ms))
            except (TimeoutError, BrowserTimeout) as exc:
                raise BatchError('Action timed out', results, timed_out=True) from exc
            except (ValueError, BrowserError) as exc:
                raise BatchError(str(exc).partition('\n')[0][:512] or 'Browser action failed', results) from exc
        return results

    async def _run(self, command: InteractiveAction, timeout_ms: int) -> ActionResult:
        page = self.page
        if isinstance(command, Click):
            await self._click(command)
        elif isinstance(command, Goto):
            url = str(command.url)
            await self.validate_url(url)
            await page.goto(url, wait_until='domcontentloaded', timeout=timeout_ms)
        elif isinstance(command, WaitForURL):
            await page.wait_for_url(command.url, wait_until='domcontentloaded', timeout=timeout_ms)
        elif isinstance(command, Fill):
            await page.locator(command.selector).fill(command.value)
        elif isinstance(command, Press):
            if command.selector:
                await page.locator(command.selector).press(command.key)
            else:
                await page.keyboard.press(command.key)
        elif isinstance(command, GetAttribute):
            return await page.locator(command.selector).get_attribute(command.name)
        elif isinstance(command, PageCommand):
            if command.action == 'get_url':
                return page.url
            if command.action == 'get_html':
                return await page.content()
            if command.action == 'screenshot':
                return await page.screenshot(scale='css')
            if command.action == 'go_back':
                await page.go_back(wait_until='domcontentloaded', timeout=timeout_ms)
            elif command.action == 'reload':
                await page.reload(wait_until='domcontentloaded', timeout=timeout_ms)
        elif isinstance(command, ElementCommand):
            target = page.locator(command.selector)
            if command.action == 'check':
                await target.check()
            elif command.action == 'hover':
                await target.hover()
            elif command.action == 'get_text':
                return await target.inner_text()
            elif command.action == 'get_image':
                return await self._image(target)
            elif command.action == 'wait_for_selector':
                await target.wait_for(state='visible')
            elif command.action == 'screenshot_element':
                image = await target.screenshot(scale='css')
                self.snapshots[command.selector] = await self._geometry(target)
                return image
        return None
