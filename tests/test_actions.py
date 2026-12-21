import asyncio
from unittest.mock import AsyncMock, Mock

import pytest
from lookyloo_models import InteractiveBatch, interactive_action
from playwright.async_api import Page

from playwrightcapture import BatchError, PageActions


def test_reject_goto_before_browser_navigation() -> None:
    page = Mock(spec=Page)
    validate = AsyncMock(side_effect=ValueError('Destination rejected'))
    actions = PageActions(page, validate)
    action = interactive_action.validate_python({'action': 'goto', 'url': 'https://example.test/'})
    with pytest.raises(BatchError, match='Destination rejected'):
        asyncio.run(actions.execute_batch(InteractiveBatch(commands=[action])))
    validate.assert_awaited_once_with('https://example.test/')
    page.goto.assert_not_called()


def test_viewport_click() -> None:
    page = Mock(spec=Page)
    page.mouse.click = AsyncMock()
    page.evaluate = AsyncMock(return_value=[300, 160])
    actions = PageActions(page, AsyncMock())
    click = interactive_action.validate_python({'action': 'click', 'x': 50, 'y': 35})
    asyncio.run(actions.execute_batch(InteractiveBatch(commands=[click])))
    with pytest.raises(BatchError, match='outside the viewport'):
        asyncio.run(actions.execute_batch(InteractiveBatch(commands=[click.model_copy(update={'y': 160})])))
    page.mouse.click.assert_awaited_once_with(50, 35)


def test_resize_before_click() -> None:
    page = Mock(spec=Page)
    target = page.locator.return_value
    target.scroll_into_view_if_needed = AsyncMock()
    target.screenshot = AsyncMock(return_value=b'png')
    target.evaluate = AsyncMock(side_effect=[[100, 100, 2, 2, 2, 2, 100, 100],
                                             [150, 100, 2, 2, 2, 2, 150, 100]])
    actions = PageActions(page, AsyncMock())
    screenshot = interactive_action.validate_python({'action': 'screenshot_element', 'selector': '#area'})
    click = interactive_action.validate_python({'action': 'click', 'selector': '#area', 'x': 20, 'y': 30})
    with pytest.raises(BatchError, match='dimensions') as failure:
        asyncio.run(actions.execute_batch(InteractiveBatch(commands=[screenshot, click])))
    assert failure.value.results == [b'png']
    assert failure.value.failed_index == 1
    target.click.assert_not_called()


def test_expired_queue_budget_skips_entire_batch() -> None:
    page = Mock(spec=Page)
    actions = PageActions(page, AsyncMock())
    batch = InteractiveBatch.model_validate({'commands': [{'action': 'get_html'}, {'action': 'click', 'selector': 'button'}]})
    with pytest.raises(BatchError) as failure:
        asyncio.run(actions.execute_batch(batch, remaining=0))
    assert failure.value.timed_out
    assert failure.value.results == []
    page.content.assert_not_called()
    page.locator.assert_not_called()


def test_timeout_stops_before_next_click() -> None:
    page = Mock(spec=Page)
    page.content.return_value = 'initial'

    async def blocked(**kwargs: object) -> None:
        await asyncio.sleep(10)

    page.locator.return_value.wait_for = AsyncMock(side_effect=blocked)
    actions = PageActions(page, AsyncMock())
    batch = InteractiveBatch.model_validate({'commands': [
        {'action': 'get_html'}, {'action': 'wait_for_selector', 'selector': '#missing'},
        {'action': 'click', 'selector': 'button'}
    ], 'timeout_ms': 100})
    with pytest.raises(BatchError) as failure:
        asyncio.run(actions.execute_batch(batch))
    assert failure.value.timed_out
    assert failure.value.results == ['initial']
    page.locator.return_value.click.assert_not_called()
