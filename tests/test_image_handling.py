"""Regression tests for the image listener shared by ordinary and live captures."""
import asyncio
from unittest.mock import AsyncMock, Mock

import pytest
from lookyloo_models import CaptureSettings, InteractiveBatch
from playwright.async_api import Page, Request

from playwrightcapture import BatchError, Capture

URL = 'https://example.test/logo.svg'
SVG = b'<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><circle r="8"/></svg>'


async def setup_capture() -> tuple[Capture, Mock]:
    capture = Capture(capture_settings=CaptureSettings(url='https://example.test/', allow_tracking=False))
    page = Mock(spec=Page)
    capture.context = Mock(new_page=AsyncMock(return_value=page))
    await capture.setup_page_capture()
    return capture, page


def image_request(body: bytes, *, url: str = URL, status: int = 200) -> Mock:
    response = Mock(ok=200 <= status < 300, status=status, body=AsyncMock(return_value=body))
    return Mock(spec=Request, url=url, resource_type='image', redirected_from=None, redirected_to=None,
                response=AsyncMock(return_value=response))


@pytest.mark.parametrize('interactive', [False, True])
def test_favicon_cache_only_contains_recognized_images(interactive: bool) -> None:
    async def run() -> None:
        capture, page = await setup_capture()
        if interactive:
            capture.get_page_actions(page, AsyncMock())
        store = capture._store_request
        assert store
        await store(image_request(SVG))
        await store(image_request(b'<html>not an image</html>'))
        await store(image_request(b''))
        await store(image_request(SVG, url=URL + '?404', status=404))
        other = image_request(SVG, url=URL + '?other')
        other.resource_type = 'document'
        await store(other)
        other.response.assert_not_awaited()
        assert capture._requests == {URL: SVG}
        capture.got_favicons = True
        late = image_request(SVG, url=URL + '?late')
        await store(late)
        assert capture._requests == {URL: SVG}
        if not interactive:
            late.response.assert_not_awaited()

    asyncio.run(run())


def test_navigation_only_clears_live_images() -> None:
    async def run() -> None:
        capture, page = await setup_capture()
        actions = capture.get_page_actions(page, AsyncMock())
        store = capture._store_request
        assert store
        request = image_request(SVG)
        request.redirected_from = image_request(b'', url='https://example.test/redirect')
        await store(request)
        request.response.return_value.body.assert_awaited_once()
        assert actions.images[URL] is capture._requests[URL]
        assert actions.images[request.redirected_from.url] == SVG
        actions._navigation(page.main_frame)
        assert URL not in actions.images
        assert capture._requests == {URL: SVG}
        capture.got_favicons = True
        await store(image_request(SVG, url=URL + '?new'))
        assert actions.images[URL + '?new'] == SVG
        assert capture._requests == {URL: SVG}

    asyncio.run(run())


def test_response_finishing_during_navigation_does_not_leak_into_new_page() -> None:
    async def run() -> None:
        capture, page = await setup_capture()
        actions = capture.get_page_actions(page, AsyncMock())
        store = capture._store_request
        assert store
        request = image_request(SVG)

        async def read_body() -> bytes:
            actions._navigation(page.main_frame)
            return SVG

        request.response.return_value.body.side_effect = read_body
        await store(request)
        assert URL not in actions.images
        assert capture._requests == {URL: SVG}

    asyncio.run(run())


@pytest.mark.parametrize('failure_mode', ['http', 'network', 'unreadable'])
def test_failed_image_is_unavailable_without_waiting_for_timeout(failure_mode: str) -> None:
    async def run() -> None:
        capture, page = await setup_capture()
        actions = capture.get_page_actions(page, AsyncMock())
        store = capture._store_request
        assert store
        if failure_mode == 'http':
            await store(image_request(b'missing', status=404))
        elif failure_mode == 'network':
            actions._request_failed(image_request(b''))
        else:
            request = image_request(b'')
            request.response.return_value.body.side_effect = RuntimeError('Body unavailable')
            await store(request)
        page.locator.return_value.scroll_into_view_if_needed = AsyncMock()
        page.locator.return_value.evaluate = AsyncMock(return_value=URL)
        batch = InteractiveBatch.model_validate({'commands': [
            {'action': 'get_image', 'selector': 'img', 'timeout_ms': 100}
        ]})
        with pytest.raises(BatchError, match='Image response unavailable') as failure:
            await actions.execute_batch(batch)
        assert not failure.value.timed_out

    asyncio.run(run())
