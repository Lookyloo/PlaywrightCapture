import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from lookyloo_models import CaptureSettings
from playwright.async_api import Error

from playwrightcapture import Capture
from playwrightcapture.exceptions import UnknownPlaywrightDevice


def test_unknown_device_stops_playwright() -> None:
    playwright = MagicMock(devices={}, stop=AsyncMock())
    settings = CaptureSettings(url='https://example.com', device_name='missing-test-device')

    async def run() -> None:
        with pytest.raises(UnknownPlaywrightDevice):
            async with Capture(capture_settings=settings):
                pytest.fail('Unexpectedly entered the capture')

    with patch('playwrightcapture.capture.async_playwright') as factory:
        factory.return_value.start = AsyncMock(return_value=playwright)
        asyncio.run(run())

    playwright.stop.assert_awaited_once()


@pytest.mark.parametrize('error', [Error('Browser launch failed'), asyncio.CancelledError()])
def test_failed_browser_launch_stops_playwright(error: BaseException) -> None:
    playwright = MagicMock(stop=AsyncMock())
    playwright['chromium'].launch = AsyncMock(side_effect=error)

    async def run() -> None:
        with pytest.raises(type(error)):
            async with Capture(capture_settings=CaptureSettings(url='https://example.com')):
                pytest.fail('Unexpectedly entered the capture')

    with patch('playwrightcapture.capture.async_playwright') as factory:
        factory.return_value.start = AsyncMock(return_value=playwright)
        asyncio.run(run())

    playwright.stop.assert_awaited_once()


def test_failed_temp_directory_closes_browser_and_driver() -> None:
    playwright = MagicMock(stop=AsyncMock())
    browser = MagicMock(close=AsyncMock())
    playwright['chromium'].launch = AsyncMock(return_value=browser)

    async def run() -> None:
        with pytest.raises(OSError, match='Cannot create capture directory'):
            async with Capture(capture_settings=CaptureSettings(url='https://example.com')):
                pytest.fail('Unexpectedly entered the capture')

    with (
        patch('playwrightcapture.capture.async_playwright') as factory,
        patch('playwrightcapture.capture.TemporaryDirectory',
              side_effect=OSError('Cannot create capture directory')),
    ):
        factory.return_value.start = AsyncMock(return_value=playwright)
        asyncio.run(run())

    browser.close.assert_awaited_once()
    playwright.stop.assert_awaited_once()
