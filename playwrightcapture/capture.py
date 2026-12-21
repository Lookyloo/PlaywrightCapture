#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import binascii
# import hashlib
import codecs
import ipaddress
import logging
import os
import random
import re
import sys
import time

from base64 import b64decode, b64encode
from contextlib import AsyncExitStack, ExitStack
from io import BytesIO
from logging import LoggerAdapter, Logger
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from typing import Any, Literal, TYPE_CHECKING
from collections.abc import Awaitable, Callable, MutableMapping, Iterable
from urllib.parse import urlparse, unquote, urljoin, urlsplit, urlunsplit, parse_qs, unquote_plus
from zipfile import ZipFile

import aiohttp
import meteorjson

from aiohttp_socks import ProxyConnector
from bs4 import BeautifulSoup
from charset_normalizer import from_bytes
from lookyloo_models import (Cookie, CaptureSettings, ViewportSettings, ProxySettings)
from playwright._impl._errors import TargetClosedError
from playwright.async_api import async_playwright, Frame, Error, Page, Download, Request, Route, ConsoleMessage
from playwright.async_api import TimeoutError as PlaywrightTimeoutError
from playwright_stealth import Stealth, ALL_EVASIONS_DISABLED_KWARGS  # type: ignore[attr-defined]
from pure_magic_rs import MagicDb
from pyfaup import Url
from rfc3161_client import TimestampRequestBuilder, TimeStampRequest, HashAlgorithm
from w3lib.html import strip_html5_whitespace
from w3lib.url import canonicalize_url, safe_url_string

from .actions import PageActions
from .exceptions import UnknownPlaywrightBrowser, UnknownPlaywrightDevice, InvalidPlaywrightParameter, PlaywrightCaptureException
from .helpers import get_local_hostnames
from .socks5dnslookup import Socks5Resolver

from asyncio import timeout

try:
    from pydub import AudioSegment
    from speech_recognition import Recognizer, AudioFile
    CAN_SOLVE_CAPTCHA = True
except ImportError:
    CAN_SOLVE_CAPTCHA = False

if sys.version_info < (3, 12):
    from typing_extensions import TypedDict
else:
    from typing import TypedDict

# ####################################


if TYPE_CHECKING:
    BROWSER = Literal['chromium', 'firefox', 'webkit']


class FramesResponse(TypedDict, total=False):

    name: str
    url: str
    content: str | None
    children: list[FramesResponse] | None


class CaptureResponse(TypedDict, total=False):

    last_redirected_url: str
    har: dict[str, Any] | None
    cookies: list[dict[str, Any]] | None
    storage: dict[str, Any] | None
    error: str | None
    error_name: str | None
    html: str | None
    frames: FramesResponse | None
    png: bytes | None
    downloaded_filename: str | None
    downloaded_file: bytes | None
    children: list[CaptureResponse] | None

    # if the capture is triggered with with_trusted_timestamps, the response contains a
    # dict[<entry name>] = '<base64 encoded timestamp response>'
    trusted_timestamps: dict[str, str] | None

    # The entries in the debug console gathered during the captue
    console_messages: list[dict[str, str | int | float]] | None

    # One day, playwright will support getting the favicon from the capture itself
    # favicon: Optional[bytes]
    # in the meantime, we need a workaround: https://github.com/Lookyloo/PlaywrightCapture/issues/45
    potential_favicons: set[bytes] | None

    # If enabled, the capture will store videos and return them
    # In a multi-page context, we might have more than one video. In that case, we do the same as for downloads: an archive
    video_filename: str | None
    video_file: bytes | None

    # For now, only the clipboard content, but might contain other things in the future
    javascript_context: dict[str, str] | None


class PlaywrightCaptureLogAdapter(LoggerAdapter):  # type: ignore[type-arg]
    """
    Prepend log entry with the UUID of the capture
    """
    def process(self, msg: str, kwargs: MutableMapping[str, Any]) -> tuple[str, MutableMapping[str, Any]]:
        if self.extra:
            return '[{}] {}'.format(self.extra['uuid'], msg), kwargs
        return msg, kwargs


class TrustedTimestampSettings(TypedDict, total=False):

    url: str
    hash_algorithm: HashAlgorithm | None
    # NOTE: can add other settings such as auth mechanism, if needed.


# good test pages:
# https://kaliiiiiiiiii.github.io/brotector/?crash=false
# https://www.browserscan.net/bot-detection
# https://fingerprint.com/products/bot-detection/
# https://fingerprintjs.github.io/BotD/main/


class Capture():

    _browsers: list[BROWSER] = ['chromium', 'firefox', 'webkit']
    _default_viewport: dict[str, int] = ViewportSettings.model_validate({'width': 1920, 'height': 1080}).model_dump(exclude_none=True)
    _default_timeout: int = 90  # set to 90s by default
    _minimal_timeout: int = 15  # set to 15s - It makes little sense to attempt a capture below that limit.

    # Do not wait for webfonts before taking screenshots.
    # 2026-04-08: Pass the env to the process in the launch call
    _env: dict[str, str | float | bool] = {'PW_TEST_SCREENSHOT_NO_FONTS_READY': '1'}

    def __init__(self, loglevel: str | int='INFO', uuid: str | None=None, *,
                 capture_settings: CaptureSettings,
                 tt_settings: TrustedTimestampSettings | None=None,
                 env: dict[str, str | float | bool] | None=None,
                 only_global_lookup: bool=True,
                 custom_local_hostnames: Iterable[str] | None=None,
                 custom_local_ips: Iterable[str] | None=None):
        """Captures a page with Playwright.

        :param loglevel: Python loglevel
        :param uuid: The UUID of the capture.
        :param capture_settings: All the settings for the capture
        :param tt_settings: The trusted timestamp settings
        :param env: Optional env variables passed to the playwright process. For remote headfull captures, pass the DISPLAY env variable there
        :param only_global_lookup: If true, blocks all non-global lookups (local files, non-public IPs)
        :param custom_local_hostnames: Custom local hostnames to block during the capture
        :param custom_local_ips: Custom local IPs to block during the capture
        """
        master_logger = logging.getLogger('playwrightcapture')
        master_logger.setLevel(loglevel)

        # #### internal variables, do not make them class vars!
        self._requests: dict[str, bytes] = {}

        # Initialize the values with getter/setter
        self._headers: dict[str, str] = {}
        self._capture_timeout: int = self._default_timeout

        # ###

        self.logger: Logger | PlaywrightCaptureLogAdapter
        self.uuid = uuid
        self.only_global_lookup = only_global_lookup
        self.blocked_hostnames = set(custom_local_hostnames) if custom_local_hostnames else {}
        self.blocked_ips = set(custom_local_ips) if custom_local_ips else {}
        if self.uuid is not None:
            self.logger = PlaywrightCaptureLogAdapter(master_logger, {'uuid': self.uuid})
        else:
            self.logger = master_logger

        self.browser_name = capture_settings.browser
        self.device_name = capture_settings.device_name
        self.socks5_dns_resolver = capture_settings.socks5_dns_resolver
        self.headless = capture_settings.headless
        # capture_settings.headless to false opens the browser in the desktop,
        # capture_settings.remote_headfull will throw the browser in xpra so they're independent.
        self.remote_headfull = capture_settings.remote_headfull
        self._init_script = capture_settings.init_script

        self._proxy: dict[str, str] | None = None
        if capture_settings.proxy:
            if isinstance(capture_settings.proxy, ProxySettings):
                self._proxy = capture_settings.proxy.model_dump(exclude_none=True)
            else:
                # The legacy option to pass 'force_tor', should have been transformed before we get here
                self.logger.error(f'Incorrect value for the proxy: {capture_settings.proxy}')

        self.headers = capture_settings.headers
        self._cookies: list[dict[str, Any]] = [cookie.model_dump(exclude_none=True) for cookie in capture_settings.cookies] if capture_settings.cookies else []
        self._storage: dict[str, Any] | None = capture_settings.storage.model_dump(exclude_none=True) if capture_settings.storage else None
        self._viewport: dict[str, int] | None = capture_settings.viewport.model_dump(exclude_none=True) if capture_settings.viewport else None
        self._user_agent: str = capture_settings.user_agent if capture_settings.user_agent else ''
        self._http_credentials: dict[str, str] | None = capture_settings.http_credentials.model_dump(exclude_none=True) if capture_settings.http_credentials else None
        self._geolocation: dict[str, float] | None = capture_settings.geolocation.model_dump(exclude_none=True) if capture_settings.geolocation else None
        self._timezone_id = str(capture_settings.timezone_id) if capture_settings.timezone_id else None
        self._locale: str = capture_settings.locale if capture_settings.locale else 'en-US'
        self._color_scheme: Literal['dark', 'light', 'no-preference', 'null'] | None = capture_settings.color_scheme if capture_settings.color_scheme else None
        self._java_script_enabled: bool = capture_settings.java_script_enabled
        self.capture_timeout = capture_settings.general_timeout_in_sec
        self.allow_tracking = capture_settings.allow_tracking
        self.rendered_hostname_only = capture_settings.rendered_hostname_only
        self.with_screenshot = capture_settings.with_screenshot
        self.with_video = capture_settings.with_video
        self.with_favicon = capture_settings.with_favicon
        self.with_trusted_timestamps = capture_settings.with_trusted_timestamps
        self.capture_depth = capture_settings.depth
        self.final_wait = capture_settings.final_wait

        self.initial_url: str
        if capture_settings.url:
            # This url could be None in transit when the thing to capture is a file (so the models allows it)
            # But at this stage, the value must have been set to the local path of the file,
            # if it is none, the capture will for sure fail.
            self.initial_url = capture_settings.url
        else:
            raise InvalidPlaywrightParameter('No URL provided, cannot capture.')

        self.initial_referer = capture_settings.referer

        self.should_retry: bool = False
        self.__network_not_idle: int = 2  # makes sure we do not wait for network idle the max amount of time the capture is allowed to take

        # Per-page capture state populated by setup_page_capture().
        self._multiple_downloads: list[tuple[str, bytes]] = []
        self._page_actions: PageActions | None = None
        self._store_request: Callable[[Request], Awaitable[None]] | None = None

        # if true, stop getting images from requests
        self.got_favicons = False

        # Initialize the magic DB
        self.magicdb = MagicDb()

        # Trusted Timestamp Settings are provided by LacusCore
        self.tt_settings = tt_settings

        # Gather console messages
        self.console_messages: list[dict[str, str | int | float]] = []

        # Store javascript context during and at the end of the capture
        self.javascript_context: dict[str, str] = {}

        # Prepare the env to use for playwright
        if env:
            self._env.update(env)

    def __prepare_proxy_aiohttp(self, proxy: dict[str, str]) -> str:
        if proxy.get('username') and proxy.get('password'):
            splitted = urlsplit(proxy['server'])
            return urlunsplit((splitted.scheme, f'{proxy["username"]}:{proxy["password"]}@{splitted.netloc}', splitted.path, splitted.query, splitted.fragment))
        return proxy['server']

    async def __aenter__(self) -> Capture:
        """Launch Playwright and the configured browser for this capture."""
        async with AsyncExitStack() as resources:
            # Remove temporary files after the browser and driver have stopped.
            files = resources.enter_context(ExitStack())

            try:
                self.playwright = await resources.enter_async_context(async_playwright())
            except Exception as e:
                raise PlaywrightCaptureException('Unable to launch Playwright.') from e

            await self._launch_browser()
            resources.push_async_callback(self._close_browser)

            # NOTE: The playwright browser context gets the path, and open/close a new file handle
            # This file is closed and deleted properly on teardwown
            self._temp_har_path = files.enter_context(NamedTemporaryFile(prefix="playwright_capture_har", suffix=".json"))

            self._temp_video_dir: str | None = None
            if self.with_video:
                self._temp_video_dir = files.enter_context(TemporaryDirectory(
                    prefix='playwright_capture_video', ignore_cleanup_errors=True))

            self._already_captured: set[str] = set()
            self.errors: list[str] = []
            self._resources = resources.pop_all()
        return self

    async def _launch_browser(self) -> None:
        """Resolve the configured browser and launch it using the active driver."""

        if self.device_name:
            if self.device_name in self.playwright.devices:
                self.browser_name = self.playwright.devices[self.device_name]['default_browser_type']
            else:
                raise UnknownPlaywrightDevice(f'Unknown device name {self.device_name}, must be in {", ".join(self.playwright.devices.keys())}')
        elif self.browser_name not in self._browsers:
            raise UnknownPlaywrightBrowser(f'Incorrect browser name {self.browser_name}, must be in {", ".join(self._browsers)}')

        args: list[str] = []
        if self.browser_name == "chromium":
            args = ['--disable-blink-features=AutomationControlled',  # Avoids setting navigator.webdriver to True
                    '--unsafely-treat-insecure-origin-as-secure',  # Allows to run crypto API on .onion URLs (See https://github.com/Lookyloo/PlaywrightCapture/issues/65)
                    ]
            if self.remote_headfull:
                # Force X, required to use xpra and the DISPLAY env variable
                args.append('--ozone-platform=x11')

        launch_env: dict[str, Any] | None = None
        if self.remote_headfull:
            # set required env variables to force the browsers to use X11
            if self.browser_name == "firefox":
                self._env.update({'MOZ_ENABLE_WAYLAND': '0', 'DISABLE_WAYLAND': '1'})
            elif self.browser_name == "webkit":
                self._env.update({'GDK_BACKEND': 'x11'})
                # debug
                # self._env.update({'DEBUG': 'pw:protocol'})
                # self._env.update({'DEBUG': 'pw:browser,pw:protocol'})

        if self._env:
            # add/override env variables
            # NOTE: process.env in the playwright config means os.environ for python
            launch_env = {**os.environ, **self._env}

        self.browser = await self.playwright[self.browser_name].launch(
            proxy=self._proxy,  # type: ignore[arg-type]
            channel="chromium" if self.browser_name == "chromium" else None,
            args=args,
            headless=self.headless,
            env=launch_env,
        )

    async def _close_browser(self) -> None:
        if self.browser.is_connected():
            try:
                await self.browser.close(reason="Closing browser at the end of the capture.")
            except Exception as e:
                # We may land in a situation where the capture was forcefully closed and the browser is already closed
                self.logger.info(f'Unable to close browser: {e}')
        else:
            self.logger.info('Browser already disconnected.')

    async def __aexit__(self, exc_type: Any, exc_value: Any, traceback: Any) -> bool:
        """Release the capture resources and propagate capture errors."""
        await self._resources.aclose()
        if exc_type:
            self.logger.warning(f'An exception occured during the capture: {exc_value}')
            return False
        return True

    def get_page_actions(self, page: Page, validate_url: Callable[[str], Awaitable[None]]) -> PageActions:
        """Attach once after setup_page_capture and before open_page to observe initial images."""
        if self._page_actions is None:
            self._page_actions = PageActions(page, validate_url)
        elif self._page_actions.page is not page:
            raise InvalidPlaywrightParameter('Page actions already attached to another page')
        return self._page_actions

    async def setup_page_capture(self) -> Page:
        """Prepare a page for a single-page capture without changing capture semantics.

        This method preserves the existing per-page setup used by capture_page:
        download tracking, request body storage for image responses, dialog
        acceptance, and the PDF download workaround in headless Chromium.
        Remote headfull sessions reuse it so the operator-driven session can still
        finalize like a normal single-page capture later on.
        """

        # We don't need to be super strict on the lock, as it simply triggers a wait for network idle before stoping the capture
        # but we still need it to be an integer in case we have more than one download triggered and one finished when the others haven't
        self.wait_for_download = 0

        # We may have multiple download triggered via JS
        self._multiple_downloads = []

        async def handle_download(download: Download) -> None:
            # This method is called when a download event is triggered from JS in a page that also renders
            try:
                self.wait_for_download += 1
                with NamedTemporaryFile() as tmp_f:
                    self.logger.info('Got a download triggered from JS.')
                    await download.save_as(tmp_f.name)
                    filename = download.suggested_filename
                    with open(tmp_f.name, "rb") as f:
                        file_content = f.read()
                    self._multiple_downloads.append((filename, file_content))
                    self.logger.info('Done with download.')
            except Exception as e:
                if download.page.is_closed():
                    # Page is closed, skip logging.
                    pass
                else:
                    self.logger.warning(f'Unable to finish download triggered from JS: {e}')
            finally:
                self.wait_for_download -= 1

        async def store_request(request: Request) -> None:
            if request.resource_type != 'image':
                return
            actions = self._page_actions
            if actions is not None and actions.page is not page:
                actions = None
            if self.got_favicons and actions is None:
                return
            generation = actions.generation if actions is not None else None
            body = None
            try:
                response = await request.response()
                if self.got_favicons and actions is None:
                    return
                # The final request will populate the entire redirect chain.
                if response and response.status in (301, 302, 303, 307, 308):
                    return
                if response and response.ok:
                    body = await response.body()
            except Exception as e:
                self.logger.debug(f'Unable to read image response: {e}')

            if actions is not None and actions.generation == generation:
                actions.record_image(request, body)

            # Favicon discovery spans the capture, including previous documents.
            # Only keep recognized images, without copying or re-reading their bytes.
            if body and not self.got_favicons:
                try:
                    m = self.magicdb.best_magic_buffer(body, None)
                    if m.mime_type.startswith('image'):
                        self._requests[request.url] = body
                except Exception as e:
                    self.logger.debug(f'Unable to identify image response: {e}')

        async def _override_content_disposition_handler(route: Route, request: Request) -> None:
            """Special case to handle PDF rendered in the browser directly"""
            try:
                response = await route.fetch()  # performs the request
                overridden_headers = {
                    **response.headers,
                    "content-disposition": 'attachment'
                }
                self.logger.info('Got a PDF in headless chromium, force download')
                await route.fulfill(response=response, headers=overridden_headers)
            except Error as e:
                self.logger.info(f'Unable to force download: {e}')
                await route.continue_()

        async def handle_console_msg(msg: ConsoleMessage) -> None:
            to_add = {'timestamp': msg.timestamp, 'type': msg.type, 'text': msg.text}

            if msg.location.get('url') is not None:
                to_add['url'] = msg.location['url']
            if msg.location.get('line') is not None:
                # can be 0
                to_add['line'] = msg.location['line']
            if msg.location.get('column') is not None:
                # can be 0
                to_add['column'] = msg.location['column']
            self.console_messages.append(to_add)

        np_retry = 3
        while np_retry > 0:
            try:
                page = await self.context.new_page()
                break
            except Error as e:
                self.logger.warning(f'Unable to create new page, the context is in a broken state: {e}')
                np_retry -= 1
                if np_retry <= 0:
                    self.should_retry = True
                    raise PlaywrightCaptureException(f'Unable to create new page: {e}') from e
                else:
                    await asyncio.sleep(1)

        if self.browser_name == 'chromium' and self.headless:
            # overwrite in chromium in headless mode, to trigger a download
            # otherwise it is rendered in the PDF viewer.
            try:
                await page.route("**/*.pdf", handler=_override_content_disposition_handler)
            except Error as e:
                self.logger.warning(f'Failed at fetching PDF in headless chromium: {e}')

        if self.allow_tracking:
            # Add authorization clickthroughs
            await self.__dialog_didomi_clickthrough(page)
            await self.__dialog_onetrust_clickthrough(page)
            await self.__dialog_hubspot_clickthrough(page)
            await self.__dialog_cookiebot_clickthrough(page)
            await self.__dialog_complianz_clickthrough(page)
            await self.__dialog_yahoo_clickthrough(page)
            await self.__dialog_ppms_clickthrough(page)
            await self.__dialog_alert_dialog_clickthrough(page)
            await self.__dialog_clickthrough(page)
            await self.__dialog_tarteaucitron_clickthrough(page)

        page.set_default_timeout((self._capture_timeout - 2) * 1000)
        # for the navigation call, force them to be shorter.
        page.set_default_navigation_timeout((self._capture_timeout / 2) * 1000)
        # trigger a callback on each request to store it in a dict indexed by URL to get it back from the favicon fetcher
        self._store_request = store_request

        page.on("requestfinished", store_request)
        page.on("dialog", lambda dialog: dialog.accept())
        page.on("download", handle_download)
        page.on("console", handle_console_msg)
        return page

    @property
    def capture_timeout(self) -> int:
        return self._capture_timeout

    @capture_timeout.setter
    def capture_timeout(self, timeout: int | None) -> None:
        # NOTE: This check is relevant, and needs to happen there
        if not timeout:
            self._capture_timeout = self._default_timeout
        else:
            if timeout < self._minimal_timeout:
                self.logger.warning(f'Timeout given: {timeout}s. Ignoring that as it makes little sense to attempt to capture a page in less than {self._minimal_timeout}s.')
                self._capture_timeout = self._minimal_timeout
            else:
                self._capture_timeout = timeout

    @property
    def headers(self) -> dict[str, str]:
        return self._headers

    @headers.setter
    def headers(self, headers: dict[str, str] | None) -> None:
        # NOTE: this is probably superseeded by the models, need to check that
        if not headers:
            return
        if isinstance(headers, dict):
            # Check if they are valid
            new_headers = {name.strip(): value.strip() for name, value in headers.items() if isinstance(name, str) and isinstance(value, str) and name.strip() and value.strip()}
            if new_headers != headers:
                self.logger.warning(f'Headers contains invalid values:\n{meteorjson.dumps(headers, option=meteorjson.OPT_INDENT_2).decode()}')
        else:
            # This shouldn't happen, but we also cannot ensure the calls leading to this are following the specs,
            # and playwright dislikes invalid HTTP headers so we rather drop them.
            self.logger.info(f'Wrong type of headers ({type(headers)}): {headers}')
            return

        # Validate the new headers, only a subset of characters are accepted
        # https://developers.cloudflare.com/rules/transform/request-header-modification/reference/header-format
        for name, value in new_headers.items():
            if re.match(r'^[\w-]+$', name) is None:
                self.logger.warning(f'Invalid HTTP Header name: {name}')
                continue
            if not value.isprintable():
                self.logger.warning(f'Invalid HTTP Header value: {value}')
                continue
            self._headers[name] = value

    def __video_size(self, viewport: dict[str, int] | None) -> dict[str, int]:
        if viewport is None:
            viewport = self._default_viewport
        pref_width = 1000
        pref_height = 1000
        pref_ratio = pref_width / pref_height
        ratio = viewport['width'] / viewport['height']
        if ratio > pref_ratio:
            return {'width': pref_width, 'height': int(viewport['height'] * (pref_width / viewport['width']))}
        else:
            return {'width': int(viewport['width'] * (pref_height / viewport['height'])), 'height': pref_height}

    async def initialize_context(self) -> None:
        device_context_settings = {}
        vp: dict[str, int] | None = None
        if self.device_name:
            device_context_settings = self.playwright.devices[self.device_name]
            # We need to make sure the device_context_settings dict doesn't contains
            # keys that are set by default in the context creation
            ua = device_context_settings.pop('user_agent', self._user_agent)
            vp = device_context_settings.pop('viewport', self._viewport)
        else:
            ua = self._user_agent
            if self._viewport:
                vp = self._viewport
            elif self.headless:
                vp = self._default_viewport
            else:
                # headfull mode and no viewport in the settings, vp is intentionally None
                # no_viewport is then passed as True, allowing resizing.
                pass

        self.context = await self.browser.new_context(
            record_har_path=self._temp_har_path.name,
            ignore_https_errors=True,
            bypass_csp=True,
            no_viewport=vp is None,  # Allows resize in headfull mode.
            java_script_enabled=self._java_script_enabled,
            http_credentials=self._http_credentials,  # type: ignore[arg-type]
            user_agent=ua,
            locale=self._locale,
            timezone_id=self._timezone_id,
            color_scheme=self._color_scheme,
            viewport=vp,  # type: ignore[arg-type]
            storage_state=self._storage,  # type: ignore[arg-type]
            record_video_dir=self._temp_video_dir,
            record_video_size=self.__video_size(vp) if self._temp_video_dir else None,  # type: ignore[arg-type]
            **device_context_settings
        )
        self.context.set_default_timeout(self._capture_timeout * 1000)
        await self.context.credentials.install()

        if self._init_script:
            await self.context.add_init_script(script=self._init_script)

        # very quick and dirty get a platform from the UA so it's not always Win32
        # This this is deprecated and not very important.
        # Ref: https://developer.mozilla.org/en-US/docs/Web/API/Navigator/platform
        if any(x in ua.lower() for x in ['windows', 'win32', 'win64']):
            _platform = 'Win32'
        elif any(x in ua.lower() for x in ['macintosh', 'mac os x', 'macos']):
            _platform = 'MacIntel'
        elif any(x in ua.lower() for x in ['linux', 'ubuntu']):
            _platform = 'Linux x86_64'
        else:
            _platform = 'Win32'

        # Enable stealth mode
        stealth = Stealth(
            **{**ALL_EVASIONS_DISABLED_KWARGS,  # type: ignore[arg-type]
               'chrome_app': True,
               'chrome_csi': True,
               'chrome_load_times': True,
               'chrome_runtime': True,
               'hairline': True,
               'iframe_content_window': True,
               'media_codecs': True,
               # 'navigator_hardware_concurrency': False,
               # 'navigator_languages': False,  # handled by playwright directly
               # 'navigator_permissions': False,  # handled by playwright directly
               'navigator_platform': True,
               'navigator_plugins': True,
               # 'navigator_user_agent': True,  # Set by playwright
               # 'navigator_vendor': False,  # It's set correctly by playwright
               'navigator_webdriver': True,
               # 'sec_ch_ua': True,
               'webgl_vendor': True,  # It's not net correctly by playwright in headless mode.

               # ## Overwrite the default values
               'navigator_languages_override': None,
               'navigator_platform_override': _platform,
               # 'navigator_user_agent_override': ua,  # Already Set in playwright context
               # 'navigator_vendor_override': None,
               # 'sec_ch_ua_override': Stealth._get_greased_chrome_sec_ua_ch(ua),
               # 'webgl_renderer_override': None,
               # 'webgl_vendor_override': None,

               # For testing
               # 'script_logging': True,
               })

        if self._cookies:
            try:
                await self.context.add_cookies(self._cookies)  # type: ignore[arg-type]
            except Exception:
                self.logger.exception(f'Unable to set cookies: {self._cookies}')

        if self.headers:
            try:
                await self.context.set_extra_http_headers(self.headers)
            except Exception:
                self.logger.exception(f'Unable to set HTTP Headers: {self.headers}')

        if self._geolocation:
            await self.context.set_geolocation(self._geolocation)  # type: ignore[arg-type]

        # NOTE: Which perms are supported by which browsers varies
        # See https://github.com/microsoft/playwright/issues/16577
        chromium_permissions = [
            'accelerometer',
            'ambient-light-sensor',
            'background-sync',
            'camera',
            'clipboard-read',
            'clipboard-write',
            'geolocation',
            'gyroscope',
            # Probably don't want these two
            # 'local-fonts',
            # 'local-network-access',
            'magnetometer',
            'microphone',
            'midi-sysex',
            'midi',
            'notifications',
            'payment-handler',
            'storage-access',
            'screen-wake-lock'
        ]

        firefox_permissions = ['geolocation', 'notifications']
        webkit_permissions = ['geolocation']

        if self.browser_name == 'webkit':
            await self.context.grant_permissions(webkit_permissions)
        elif self.browser_name == 'firefox':
            await self.context.grant_permissions(firefox_permissions)
        elif self.browser_name == 'chromium':
            await self.context.grant_permissions(chromium_permissions)

        # Apply stealth
        await stealth.apply_stealth_async(self.context)

    async def __cloudflare_bypass_attempt(self, page: Page) -> None:
        # This method aims to bypass cloudflare checks, but it mostly doesn't work.
        max_tries = 5
        try:
            while max_tries > 0:
                # cf_locator = page.frame_locator("iframe[title=\"Widget containing a Cloudflare security challenge\"]").get_by_label("Verify you are human")
                cf_locator = page.frame_locator("iframe[title=\"Widget containing a Cloudflare security challenge\"]").get_by_role("checkbox")
                await self._safe_wait(page, 5)
                await cf_locator.click(force=True, position={"x": random.uniform(1, 32), "y": random.uniform(1, 32)})
                self.logger.info('Cloudflare widget visible.')
                await self._safe_wait(page, 5)
                await self._wait_for_random_timeout(page, 2)
                spinner = page.locator('#challenge-spinner')
                while True:
                    if await spinner.is_visible():
                        self.logger.info('Cloudflare spinner visible.')
                        await self._wait_for_random_timeout(page, 2)
                    else:
                        self.logger.info('Cloudflare spinner not visible.')
                        break
                max_tries -= 1
                await self._wait_for_random_timeout(page, 5)
        except Exception as e:
            self.logger.info(f'Unable to find Cloudflare locator: {e}')

    async def __dialog_didomi_clickthrough(self, page: Page) -> None:
        # Setup the handler.
        async def handler() -> None:
            self.logger.debug('Didomi dialog found, clicking through.')
            if await page.locator("#didomi-notice-agree-button").is_visible():
                await page.locator("#didomi-notice-agree-button").click(timeout=3000)

        await page.add_locator_handler(page.locator(".didomi-popup-view").last, handler, times=1, no_wait_after=True)
        self.logger.info('Didomi handler added')

    async def __dialog_onetrust_clickthrough(self, page: Page) -> None:
        async def handler() -> None:
            if await page.locator("#onetrust-accept-btn-handler").is_visible():
                await page.locator("#onetrust-accept-btn-handler").click(timeout=2000)

        await page.add_locator_handler(
            page.locator('#onetrust-banner-sdk').last,
            handler,
            times=1, no_wait_after=True
        )
        self.logger.info('OT handler added')

    async def __dialog_hubspot_clickthrough(self, page: Page) -> None:
        async def handler() -> None:
            if await page.locator("#hs-eu-confirmation-button").is_visible():
                await page.locator("#hs-eu-confirmation-button").click(timeout=2000)

        await page.add_locator_handler(
            page.locator('#hs-eu-cookie-confirmation').last,
            handler,
            times=1, no_wait_after=True
        )
        self.logger.info('HS handler added')

    async def __dialog_cookiebot_clickthrough(self, page: Page) -> None:
        async def handler() -> None:
            if await page.locator("#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll").is_visible():
                await page.locator("#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll").click(timeout=2000)

        await page.add_locator_handler(
            page.locator('#CybotCookiebotDialogBody'),
            handler,
            times=1, no_wait_after=True
        )
        self.logger.info('Cookiebot handler added')

    async def __dialog_alert_dialog_clickthrough(self, page: Page) -> None:
        async def handler() -> None:
            if await page.locator('#onetrust-button-group').locator("#onetrust-accept-btn-handler").is_visible():
                await page.locator('#onetrust-button-group').locator("#onetrust-accept-btn-handler").click(timeout=1000)
            else:
                self.logger.info('Consent window found (alert dialog), but no button to click through.')

        await page.add_locator_handler(
            page.get_by_role("alertdialog").last,
            handler,
            times=1, no_wait_after=True
        )
        self.logger.info('alert dialog handler added')

    async def __dialog_clickthrough(self, page: Page) -> None:
        async def handler() -> None:
            if await page.locator(".qc-cmp2-summary-buttons").locator("button").first.is_visible():
                self.logger.info('Consent window found, clicking through.')
                await page.locator(".qc-cmp2-summary-buttons").locator("button").locator("nth=-1").click(timeout=2000)
            elif await page.locator("#popin_tc_privacy").locator("#popin_tc_privacy_button_2").is_visible():
                self.logger.info('Consent window found, clicking through.')
                await page.locator("#popin_tc_privacy").locator("#popin_tc_privacy_button_2").click(timeout=2000)
            elif await page.get_by_test_id("uc-accept-all-button").is_visible():
                self.logger.info('Consent window found, clicking through.')
                await page.get_by_test_id("uc-accept-all-button").click(timeout=2000)
            elif await page.locator('#axeptio_btn_acceptAll').is_visible():
                await page.locator('#axeptio_btn_acceptAll').click(timeout=2000)
            elif await page.locator('.fc-cta-consent').is_visible():
                # https://developers.google.com/funding-choices/fc-api-docs
                await page.locator('.fc-cta-consent').click(timeout=2000)
            else:
                self.logger.info('Consent window found (dialog), but no button to click through.')
        await page.add_locator_handler(
            page.get_by_role("dialog").last,
            handler,
            times=1, no_wait_after=True
        )
        self.logger.info('dialog handler added')

    async def __dialog_complianz_clickthrough(self, page: Page) -> None:
        async def handler() -> None:
            if await page.locator('.cmplz-show').first.locator("button.cmplz-accept").is_visible():
                await page.locator('.cmplz-show').first.locator("button.cmplz-accept").click(timeout=2000)

        await page.add_locator_handler(
            page.locator('.cmplz-show').first,
            handler,
            times=1, no_wait_after=True
        )
        self.logger.info('Complianz handler added')

    async def __dialog_yahoo_clickthrough(self, page: Page) -> None:
        async def handler() -> None:
            if await page.locator('.con-wizard').locator("button.accept-all").is_visible():
                await page.locator('.con-wizard').locator("button.accept-all").click(timeout=2000)

        await page.add_locator_handler(
            page.locator('.con-wizard'),
            handler,
            times=1, no_wait_after=True
        )
        self.logger.info('Yahoo handler added')

    async def __dialog_tarteaucitron_clickthrough(self, page: Page) -> None:
        # https://github.com/AmauriC/tarteaucitron.js/
        async def handler() -> None:
            if await page.locator('#tarteaucitronAlertBig').locator('button.tarteaucitronAllow').is_visible():
                self.logger.debug('Got TarteAuCitron big , clicking through.')
                await page.locator('#tarteaucitronAlertBig').locator("button.tarteaucitronAllow").click(timeout=2000)
            elif await page.locator('#tarteaucitronAlertSmall').locator('button.tarteaucitronAllow').is_visible():
                self.logger.debug('Got TarteAuCitron small, clicking through.')
                await page.locator('#tarteaucitronAlertSmall').locator("button.tarteaucitronAllow").click(timeout=2000)

        await page.add_locator_handler(
            page.locator('#tarteaucitronAlertBig'),
            handler,
            times=1, no_wait_after=True
        )
        await page.add_locator_handler(
            page.locator('#tarteaucitronAlertSmall'),
            handler,
            times=1, no_wait_after=True
        )
        self.logger.info('TarteAuCitron handler added')

    async def __dialog_ppms_clickthrough(self, page: Page) -> None:
        async def handler() -> None:
            if await page.locator('.ppms_cm_popup_overlay').locator("button.ppms_cm_agree-to-all").is_visible():
                await page.locator('.ppms_cm_popup_overlay').locator("button.ppms_cm_agree-to-all").click(timeout=2000)

        await page.add_locator_handler(
            page.locator('#ppms_cm_popup_overlay'),
            handler,
            times=1, no_wait_after=True
        )
        self.logger.info('Piwik handler added')

    async def __frame_consent(self, frame: Frame) -> bool:
        """Search & Click content in iframes. Cannot easily use the locator handler for this without having many many handlers.
        And the iframes don't have a title or a role to easily identify them so we just try with generic locators that vary by language."""

        labels_to_click: list[str] = [
            # German
            "Alle akzeptieren",
            "Zustimmen & weiter",
            # French
            "Accepter et continuer",
            "Tout accepter",
            "Accepter",
            "Accepter les cookies",
            "Autoriser",
            # English
            "Accept & continue",
            "Accept all",
            "Accept",
            "Agree and close",
            "I agree",
            "Agree",
            # Dutch
            "Accepteer",
            # Spanish
            "Aceptar todo",
            # Italian
            "Accetta tutto",
            # Arabic
            "قبول الكل",
            # Portuguese
            "Aceitar tudo",
            # Polish
            "Akceptuj wszystko",
        ]

        got_button: bool = False
        try:
            try:
                async with timeout(3):
                    if await frame.locator("button.button__acceptAll").is_visible():
                        self.logger.info('Consent window found, clicking through.')
                        got_button = True
                        await frame.locator("button.button__acceptAll").click(timeout=2000)
            except TimeoutError as e:
                self.logger.warning(f'Frame consent timeout: {e}')

            for label in labels_to_click:
                try:
                    async with timeout(2):
                        if await frame.get_by_label(label).is_visible():
                            got_button = True
                            self.logger.debug(f'Got button by label on frame: {label}')
                            await frame.get_by_label(label).click(timeout=1000)
                            break
                except TimeoutError as e:
                    self.logger.warning(f'Consent timeout (label {label}) : {e}')

                try:
                    async with timeout(2):
                        if await frame.get_by_role("button", name=label).is_visible():
                            got_button = True
                            self.logger.debug(f'Got button by role on frame: {label}')
                            await frame.get_by_role("button", name=label).click(timeout=1000)
                            break
                except TimeoutError as e:
                    self.logger.warning(f'Frame consent timeout (button {label}): {e}')
        except Exception as e:
            self.logger.info(f'Issue with consent validation: {e}')
        return got_button

    async def _move_time_forward(self, page: Page, time: int) -> None:
        time = max(time, 7)
        try:
            async with timeout(3):
                await page.clock.run_for(random.randint((time - 5) * 1000,
                                                        (time + 5) * 1000))
                self.logger.debug(f'Moved time forward by ~{time}s.')
        except TimeoutError:
            self.logger.info('Unable to move time forward.')
        except Exception as e:
            self.logger.info(f'Error while moving time forward: {e}')

    async def __instrumentation(self, page: Page, url: str) -> None:
        try:
            # NOTE: the clock must be installed after the page is loaded, otherwise it sometimes cause the complete capture to hang.
            await page.clock.install()
            clock_set = True
        except Error as e:
            self.logger.info(f'Unable to install the clock: {e}')
            clock_set = False

        # page instrumentation
        await self._wait_for_random_timeout(page, 5)  # Wait 5 sec after document loaded
        self.logger.debug('Start instrumentation.')

        # check if we have anything on the page. If we don't, the page is not working properly.
        if await self._failsafe_get_content(page.main_frame):
            self.logger.debug('Got rendered content')

            # ==== recaptcha
            # Same technique as: https://github.com/NikolaiT/uncaptcha3
            if CAN_SOLVE_CAPTCHA:
                try:
                    if (await page.locator("//iframe[@title='reCAPTCHA']").first.is_visible()
                            and await page.locator("//iframe[@title='reCAPTCHA']").first.is_enabled(timeout=2000)):
                        self.logger.info('Found a captcha')
                        await self._recaptcha_solver(page)
                except PlaywrightTimeoutError as e:
                    self.logger.info(f'Captcha on {url} is not ready: {e}')
                except TargetClosedError as e:
                    self.logger.warning(f'Target closed while resolving captcha on {url}: {e}')
                except Error as e:
                    self.logger.warning(f'Error while resolving captcha on {url}: {e}')
                except TimeoutError as e:
                    self.logger.warning(f'[Timeout] Error while resolving captcha on {url}: {e}')
                except Exception as e:
                    self.logger.exception(f'General error with captcha solving on {url}: {e}')
            # ======
            # NOTE: testing
            # await self.__cloudflare_bypass_attempt(page)
            self.logger.debug('Done with captcha.')

            # move mouse
            try:
                async with timeout(5):
                    await page.mouse.move(x=random.uniform(300, 800), y=random.uniform(200, 500))
                    self.logger.debug('Moved mouse.')
            except TimeoutError:
                self.logger.debug('Moving the mouse caused a timeout.')

            await self._wait_for_random_timeout(page, 5)
            self.logger.debug('Keep going after moving mouse.')

            if self.allow_tracking:
                await self._wait_for_random_timeout(page, 5)
                # This event is required trigger the add_locator_handler
                try:
                    if await page.locator("body").first.is_visible():
                        self.logger.debug('Got body.')
                        await page.locator("body").first.click(button="right",
                                                               timeout=5000,
                                                               delay=50)
                        self.logger.debug('Clicked on body.')
                except Exception as e:
                    self.logger.warning(f'Could not find body: {e}')

                await self._wait_for_random_timeout(page, 5)
                # triggering clicks on very generic frames is sometimes impossible, using button and common language.
                self.logger.debug('Check other frames for button')
                for frame in page.frames:
                    if await self.__frame_consent(frame):
                        await self._wait_for_random_timeout(page, 10)  # Wait 10 sec after click
                self.logger.debug('Done with frames.')

                self.logger.debug('Check main frame for button')
                if await self.__frame_consent(page.main_frame):
                    self.logger.debug('Got button on main frame')
                    await self._wait_for_random_timeout(page, 10)  # Wait 10 sec after click

            if clock_set:
                await self._move_time_forward(page, 10)

            # Parse the URL. If there is a fragment, we need to scroll to it manually
            parsed_url = urlparse(url, allow_fragments=True)

            if parsed_url.fragment:
                # We got a fragment, make sure we go to it and scroll only a little bit.
                fragment = unquote(parsed_url.fragment)
                try:
                    await page.locator(f'id={fragment}').first.scroll_into_view_if_needed(timeout=3000)
                    self.logger.debug('Jumped to fragment.')
                    await self._wait_for_random_timeout(page, 2)
                except PlaywrightTimeoutError as e:
                    self.logger.info(f'Unable to go to fragment "{fragment}" (timeout): {e}')
                except TargetClosedError as e:
                    self.logger.warning(f'Target closed, unable to go to fragment "{fragment}": {e}')
                except Error as e:
                    self.logger.exception(f'Unable to go to fragment "{fragment}": {e}')
                except TimeoutError:
                    self.logger.debug('Unable to scroll due to timeout')
                except (asyncio.CancelledError):
                    self.logger.debug('Unable to scroll due to timeout, call canceled')
                await self._safe_mouse_wheel(page, delta_x_max=0, delta_y_max=200)
            else:
                # scroll more
                await self._safe_mouse_wheel(page, delta_x_max=0, delta_y_max=1000)

            await self._wait_for_random_timeout(page, 3)
            self.logger.debug('Keep going after moving on page.')

            try:
                async with timeout(5):
                    await page.keyboard.press('PageUp')
                    self.logger.debug('PageUp on keyboard')
                    await self._wait_for_random_timeout(page, 3)
                    await page.keyboard.press('PageDown')
                    self.logger.debug('PageDown on keyboard')
            except TimeoutError:
                self.logger.debug('Using keyboard caused a timeout.')
            except Error as e:
                self.logger.debug(f'Unable to use keyboard: {e}')

        if self.wait_for_download > 0:
            self.logger.info('Waiting for download to finish...')
            await self._safe_wait(page, 20)

        if clock_set:
            # fast forward ~30s
            await self._move_time_forward(page, 30)

        self.logger.debug('Done with instrumentation.')
        # Wait at least 5 sec after instrumentation
        self.logger.debug(f'Waiting another {max(self.final_wait, 5)}s.')
        await self._wait_for_random_timeout(page, max(self.final_wait, 5))
        await self._safe_wait(page)
        self.logger.debug('Done with waiting.')

    async def _safe_get_storage_state(self, page: Page, in_secure_context: bool) -> dict[str, Any]:
        # Collect storage state, including IndexedDB, to capture the full browser state.
        # 2026-09-08: add WebAuth credentials
        # 2026-09-17: Add opfs
        # 2026-10-06: Do not try to get the OPFS from non-secure context, it always fails.
        if not in_secure_context:
            self.logger.info("Not in a secure context, skip OPFS.")

        to_store = {'indexed_db': True, 'opfs': in_secure_context, 'credentials': True}
        # Quite a few captures fail either on opfs or on indexed db, so we hav a few fallbacks
        while True:
            try:
                async with timeout(15):
                    return await self.context.storage_state(**to_store)  # type: ignore[return-value,arg-type]
            except TimeoutError:
                self.logger.warning("Unable to get storage (timeout).")
                self.errors.append("Unable to get the storage (timeout).")
                self.should_retry = True
                break
            except Error as e:
                if to_store['indexed_db'] and 'IndexedDB' in str(e):
                    to_store['indexed_db'] = False
                    self.errors.append('Unable to get the IndexedDB')
                    self.logger.warning(f"Unable to get the IndexedDB: {e}")
                    continue
                if to_store['opfs'] and 'OPFS' in str(e):
                    to_store['opfs'] = False
                    self.errors.append('Unable to get the OPFS')
                    self.logger.warning(f"Unable to get the OPFS: {e}")
                    continue

                if not to_store['indexed_db'] and not to_store['opfs']:
                    # we disabled both options, quit
                    self.should_retry = True
                    self.errors.append(f'Unable to get the storage at all: {e}')
                    self.logger.warning(f"Unable to get the storage at all: {e}")
                    break
            except Exception as e:
                # When the driver explodes for no clear reason.
                self.logger.warning(f"[Generic Exception] Unable to get the storage: {e}")
                self.errors.append(f'[Generic Exception] Unable to get the storage: {e}')
                self.should_retry = True
                break
        return {}

    async def _finalize_capture(
        self,
        *,
        page: Page,
        to_return: CaptureResponse,
    ) -> None:
        """Common finalization logic for captures (downloads, cookies, storage, HAR, socks5, timestamps)."""

        self.logger.debug('Finishing up capture (helper).')
        in_secure_context = any(page.url.startswith(b) for b in ['https://', 'file://', 'http://localhost'])

        # We may have multiple downloads triggered via JS; if so, deduplicate them and,
        # when there is more than one, bundle them into a zip stored in-memory.
        # This mirrors the behavior previously implemented at the end of capture_page.
        if self._multiple_downloads:
            if multiple_dls := set(self._multiple_downloads):
                if len(multiple_dls) == 1:
                    dl = multiple_dls.pop()
                    to_return["downloaded_filename"] = dl[0]
                    to_return["downloaded_file"] = dl[1]
                else:
                    mem_zip = BytesIO()
                    to_return["downloaded_filename"] = f'{self.uuid}_multiple_downloads.zip'
                    with ZipFile(mem_zip, 'w') as z:
                        for i, f_details in enumerate(multiple_dls):
                            filename, file_content = f_details
                            z.writestr(f'{i}_{filename}', file_content)
                    to_return["downloaded_file"] = mem_zip.getvalue()

        # Collect cookies from the context (may time out or fail depending on page state).
        try:
            async with timeout(15):
                # The response must contain jsonable elements, use the model to normalize.
                to_return['cookies'] = [Cookie.model_validate(c).model_dump(exclude_none=True) for c in await self.context.cookies()]
        except TimeoutError:
            self.logger.warning("Unable to get cookies (timeout).")
            self.errors.append("Unable to get the cookies (timeout).")
            self.should_retry = True
        except Error as e:
            self.logger.warning(f"Unable to get cookies: {e}")
            self.errors.append(f'Unable to get the cookies: {e}')
            self.should_retry = True
        except Exception as e:
            # When the driver explodes for no clear reason.
            self.logger.warning(f"[Generic Exception] Unable to get cookies: {e}")
            self.errors.append(f'[Generic Exception] Unable to get the cookies: {e}')
            self.should_retry = True

        to_return['storage'] = await self._safe_get_storage_state(page, in_secure_context=in_secure_context)

        if self.browser_name == 'chromium':
            # not supported in other browsers (permissions)
            try:
                if in_secure_context:
                    # get the content of the clipboard, if any
                    if clipboard_content := await page.evaluate('() => navigator.clipboard.readText()'):
                        self.javascript_context['clipboard_content'] = clipboard_content
            except Exception as e:
                self.logger.warning(f"Unable to get clipboard content: {e}")

        if self.javascript_context:
            to_return['javascript_context'] = self.javascript_context

        try:
            if page.is_closed():
                self.logger.info('Page already closed.')
            else:
                # Remove request listener if we set one; best-effort only as it is
                # primarily used for favicon extraction and should not break captures.
                if self._store_request is not None:
                    try:
                        page.remove_listener("requestfinished", self._store_request)
                    except Exception:
                        # Best-effort only
                        pass

                try:
                    # Give in-flight operations a short grace period, then switch the
                    # context offline to stop further network activity before closing.
                    await asyncio.sleep(1)
                    async with timeout(3):
                        await self.context.set_offline(True)
                        self.logger.debug('Page offline.')
                except TimeoutError:
                    self.logger.debug("Unable switch offline.")

                try:
                    # Finally close the page itself; failures here are non-fatal but
                    # are logged to help debug flaky environments.
                    async with timeout(5):
                        await page.close(reason="Closing the page because the capture finished.")
                        self.logger.debug('Page closed.')
                except TimeoutError:
                    self.logger.warning("Unable close page.")

            # Close the context to flush the HAR file to disk, then load it.
            if self.context.is_closed():
                self.logger.info('Context already closed.')
            else:
                async with timeout(30):
                    # context needs to be closed to generate the HAR
                    await self.context.close(reason="Closing the context because the capture finished.")
                    self.logger.debug('Context closed.')

            self._temp_har_path.seek(0)
            to_return['har'] = meteorjson.loads(self._temp_har_path.read())
            self.logger.debug('Got HAR.')

            if self.with_video and self._temp_video_dir:
                videos: list[tuple[str, bytes]] = []
                for video_file in Path(self._temp_video_dir).iterdir():
                    with video_file.open('rb') as _vf:
                        videos.append((os.path.basename(video_file), _vf.read()))

                if len(videos) == 1:
                    to_return["video_filename"] = videos[0][0]
                    to_return["video_file"] = videos[0][1]
                else:
                    mem_zip = BytesIO()
                    to_return["video_filename"] = f'{self.uuid}_multiple_videos.zip'
                    with ZipFile(mem_zip, 'w') as z:
                        for i, f_details in enumerate(videos):
                            filename, file_content = f_details
                            z.writestr(f'{i}_{filename}', file_content)
                    to_return["video_file"] = mem_zip.getvalue()

            # When using a socks5 proxy, post-process the HAR to resolve IPs via
            # the proxy so the stored HAR contains addresses consistent with what
            # the proxy saw.
            if (to_return.get('har') and self._proxy and self._proxy.get('server')
                    and self._proxy['server'].startswith('socks5')):
                if har := to_return['har']:  # Could be None
                    try:
                        async with timeout(120):
                            await self.socks5_resolver(har)
                    except TimeoutError:
                        self.logger.warning("Unable to resolve all the IPs via the socks5 proxy.")
                        self.errors.append("Unable to resolve all the IPs via the socks5 proxy.")
                        self.should_retry = True

        except TimeoutError:
            # If closing the context or generating the HAR takes too long, the
            # capture is considered incomplete but we still return what we have.
            self.logger.warning("[Timeout] Unable to close context at the end of the capture.")
            self.errors.append("[Timeout] Unable to close context at the end of the capture.")
            self.should_retry = True
            # In case of timeout, let the exception reach the async calls
            await asyncio.sleep(1)
        except Exception as e:
            # Any other unexpected failure while finalizing the capture is logged
            # and surfaced as a generic HAR-generation error.
            self.logger.warning(f"Other exception while finishing up the capture: {e}.")
            self.errors.append(f'Unable to generate HAR file: {e}')

        if self.errors:
            to_return['error'] = '\n'.join(self.errors)
        if self.with_trusted_timestamps:
            try:
                await self._get_trusted_timestamps(to_return)
            except Exception as e:
                self.logger.warning(f'Unable to get trusted timestamps: {e}')
        if self.console_messages:
            to_return['console_messages'] = self.console_messages

    def __check_local_url(self, url: str) -> tuple[bool, str]:
        try:
            _url = Url(url)
        except ValueError as e:
            self.logger.warning(f"Unable to parse URL: {url}: {e}")
            return False, f"Unable to parse URL '{url}', blocked."

        if not _url.host:
            self.logger.info(f"Missing Host: {url}")
            return False, f"Missing host in URL '{url}', blocked."
        try:
            ip = ipaddress.ip_address(_url.host.try_into_ip())
            if str(ip) in self.blocked_ips:
                self.logger.warning(f"Attempt to open a custom blocked IP: {url}")
                return False, f"Attempted to open {url}, blocked."
            if ip.is_global:
                return True, "Global IP"
            # Non-global IP
            self.logger.warning(f"Attempt to open a non-public IP: {url}")
            return False, f"Attempted to open {url}, blocked."
        except ValueError:
            # not an IP, continue to hostname
            pass

        try:
            hostname = _url.host.try_into_hostname()
            if not hostname:
                self.logger.warning(f"Missing hostname: {url}")
                return False, f"Missing hostname in URL '{url}', blocked."
            elif str(hostname) in self.blocked_hostnames:
                self.logger.warning(f"Attempt to open {hostname} (custom block): {url}")
                return False, f"Attempted to open {hostname}, blocked."
            elif str(hostname) == 'localhost':
                # NOTE: probsbly a duplicate from below
                self.logger.warning(f"Attempt to open localhost: {url}")
                return False, "Attempted to open localhost, blocked."
            elif str(hostname) in get_local_hostnames():
                self.logger.warning(f"Attempt to open {hostname} (local in /etc/hosts): {url}")
                return False, f"Attempted to open {hostname}, blocked."
            elif suffix := hostname.suffix:
                if str(suffix) == 'local':
                    # Got a local domain
                    self.logger.warning(f"Attempt to open a local domain: {url}")
                    return False, f"Attempted to open {url}, blocked."
            # NOTE: may want to add other things there, but do not want to trigger a domain resolution.
            return True, "Public hostname"
        except ValueError as e:
            # not an hostname
            self.logger.warning(f"Couldn't parse URL ({url}), cannot find hostname: {e}")

        # should not happen (should have an IP or a hostname)
        self.logger.warning(f"Opening a weird URL: {url}")
        return False, f"Attempted to open a weird URL '{url}', blocked."

    async def open_page(self, page: Page, url: str | None = None, referer: str | None=None) -> None:
        """This method opens the page but does nothing with it. Use it only if you need a custom instrumentation.
        The usecase in lookyloo's context is to have a headfull capture in Xpra.
        Prefer using `capture_page` instead.
        """

        async def catch_file_route(route: Route, request: Request) -> None:
            if unquote(request.url) == url:
                # the path we're trying to capture, it's fine
                await route.continue_()
            else:
                # block everything else
                self.logger.warning(f"Attempt to open a local file: {request.url}")
                await route.fulfill(status=404, content_type="text/plain", body=f"Attempted to open {request.url}, blocked.")

        async def catch_local_route(route: Route, request: Request) -> None:
            if request.url == url:
                # the URL we want to capture, all good
                await route.continue_()
            else:
                # other URLs
                public, message = self.__check_local_url(request.url)
                if public:
                    await route.continue_()
                else:
                    await route.fulfill(status=404, content_type="text/plain", body=message)

        if self.only_global_lookup:
            # routes are processed in reverse order, the latest one in this list is processed first
            # See: https://playwright.dev/python/docs/api/class-route#route-fallback
            await page.route("**/*", handler=catch_local_route)  # last one to be checked
            # unless they're the actual URL we're rendering, block.
            await page.route("file:**/*", handler=catch_file_route)

            # these schemes are allowed to continue by default, they do not hit anything private
            allowed_schemes = [
                # blob URLs, they're always fine as their content is created in memory by the browser
                # https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Schemes/blob
                "blob:**/*",
                # filesystem URLs, they point to cache or a virtual file system that is browser managed
                # https://developer.mozilla.org/en-US/docs/Web/API/File_System_API
                "filesystem:**/*",
                # also purely internal to the browser
                "chrome-extension:**/*"
            ]
            for scheme in allowed_schemes:
                await page.route(scheme, lambda route: route.continue_())
        if not url:
            url = self.initial_url
        try:
            await page.goto(url, wait_until='domcontentloaded', referer=referer if referer else self.initial_referer)
            try:
                await page.bring_to_front()
                self.logger.debug('Page moved to front.')
            except Error as e:
                self.logger.warning(f'Unable to bring the page to the front: {e}.')

        except Error as initial_error:
            self._update_exceptions(initial_error)
            # So this one is really annoying: chromium raises a net::ERR_ABORTED when it hits a download
            if initial_error.name in ['Download is starting', 'net::ERR_ABORTED']:
                # page.goto failed, but it triggered a download event.
                # Let's re-trigger it.
                try:
                    async with page.expect_download() as download_info:
                        try:
                            await page.goto(url, referer=referer if referer else self.initial_referer)
                        except Exception:
                            pass
                        with NamedTemporaryFile() as tmp_f:
                            download = await download_info.value
                            await download.save_as(tmp_f.name)
                            filename = download.suggested_filename
                            with open(tmp_f.name, "rb") as f:
                                file_content = f.read()
                            self._multiple_downloads.append((filename, file_content))
                except PlaywrightTimeoutError:
                    self.logger.debug('No download has been triggered.')
                    raise initial_error
                except Error as e:
                    try:
                        error_msg = download.failure()
                        if not error_msg:
                            raise e
                        self.errors.append(f"Error while downloading: {error_msg}")
                        self.logger.info(f'Error while downloading: {error_msg}')
                        self.should_retry = True
                    except Exception:
                        raise e
            else:
                raise initial_error
        else:
            await self._wait_for_random_timeout(page, 5)  # Wait 5 sec after document loaded

    async def capture_page(self, url: str | None=None, *, max_depth_capture_time: int,
                           referer: str | None=None,
                           page: Page | None=None, depth: int | None = None,
                           current_page_only: bool=False,
                           ) -> CaptureResponse:
        """Capture a URL and optionally recurse into child links.

        When `page` is not provided, this method creates and prepares a new page,
        performs the navigation, and finalizes the capture before returning.
        Recursive child captures reuse the existing page and therefore skip the
        outer setup/finalization path.

        When `current_page_only` is True the method snapshots the page as-is
        (no navigation, no recursion) and then finalizes.  This is the path
        used by remote headfull captures after setup_page_capture has already been
        called by the caller.

        The `url` field is only needed when the URL to capture isn't the initial one (depth>0)
        """

        to_return: CaptureResponse = {}
        capturing_sub = False

        if current_page_only:
            # No instrumentation.
            if page is None:
                raise InvalidPlaywrightParameter('current_page_only requires an initialized page')
        else:
            if page is None:
                page = await self.setup_page_capture()
            else:
                # Automated capture with depth > 0
                capturing_sub = True

        try:
            if not current_page_only:
                # Standard navigation + capture path.
                if not url:
                    url = self.initial_url
                await self.open_page(page, url=url if url else self.initial_url,
                                     referer=referer if referer else self.initial_referer)

                try:
                    if self.headless:
                        await self.__instrumentation(page, url)
                    else:
                        self.logger.debug('Headed mode, skipping instrumentation.')
                        await self._wait_for_random_timeout(page, self._capture_timeout - 5)
                except Exception as e:
                    self.logger.warning(f'Error during instrumentation: {e}')
                    raise e

            # ### --------------------------------------
            # NOTE 2025-11-12: disabling the offline setting as it doesn't seem
            # to solve the issue with the frames, but causes some failure
            # while getting the stored state

            # Pass browser to offline mode to get content and make screenshot
            # await self.context.set_offline(True)
            # await self._safe_wait(page, 5)
            # self.logger.info('Browser offline.')
            # Abort everything
            # await page.route("**/*", lambda route: route.abort())
            # await self._safe_wait(page, 5)

            to_return['frames'] = await self.make_frame_tree(page.main_frame)

            # ### --------------------------------------

            # The first content is what we call rendered HTML, keep it as-is
            if frames := to_return.get('frames'):
                if content := frames.get('content'):
                    to_return['html'] = content
                if u := frames.get('url'):
                    if not u:
                        self.logger.error('Unable to get the URL of the main frame.')
                        u = '/!\\ Unknown /!\\'
                    to_return['last_redirected_url'] = u

            if 'html' in to_return and to_return['html'] is not None and self.with_favicon:
                # We're probably (?) safe only looking for favicons in the main frame.
                # TODO: check that?
                try:
                    to_return['potential_favicons'] = await self.get_favicons(page.url, to_return['html'])
                    self.got_favicons = True
                except TimeoutError as e:
                    self.logger.warning(f'[Timeout] Unable to get favicons: {e}')
                except Exception as e:
                    self.logger.warning(f'Unable to get favicons: {e}')

            if self.with_screenshot:
                to_return['png'] = await self._failsafe_get_screenshot(page)

            # Keep that all the way down there in case the capture failed.
            if captured_url := to_return.get('last_redirected_url'):
                self._already_captured.add(captured_url)
            else:
                self._already_captured.add(page.url)

            if depth is None:
                # fallback for the first call
                depth = self.capture_depth

            if depth is not None and depth > 0 and to_return.get('html') and to_return['html']:
                # TODO with children frames:
                # 1. if the frame has a URL, use that as base URL/referer for the subsequent captures
                # 2. if it doesn't, the base URL is the url of the parent (which may or may not be the main frame)
                if child_urls := self._get_links_from_rendered_page(page.url, to_return['html']):
                    to_return['children'] = []
                    depth -= 1
                    total_urls = len(child_urls)
                    max_capture_time = max(int(max_depth_capture_time / total_urls), self._minimal_timeout)
                    max_captures = int(max_depth_capture_time / max_capture_time)
                    if max_captures < total_urls:
                        self.logger.warning(f'Attempting to capture URLs from {page.url} but there are too many ({total_urls}) to capture in too little time. Only capturing the first {max_captures} URLs in the page.')
                        if max_captures <= 0:
                            # We don't really have time for even one capture, but let's try anyway.
                            child_urls = child_urls[:1]
                        else:
                            child_urls = child_urls[:max_captures]
                    self.logger.info(f'Capturing children, {max_captures} URLs')
                    consecutive_errors = 0
                    for index, url in enumerate(child_urls):
                        self.logger.info(f'Capture child {url} - Timeout: {max_capture_time}s')
                        start_time = time.time()
                        if page.is_closed():
                            self.logger.info('Page is closed, unable to capture children.')
                            break
                        try:
                            async with timeout(max_capture_time + 1):  # just adding a bit of padding so playwright has the chance to raise the exception first
                                child_capture = await self.capture_page(
                                    url=url, referer=page.url,
                                    page=page, depth=depth,
                                    max_depth_capture_time=max_capture_time)
                                if self.with_trusted_timestamps:
                                    try:
                                        await self._get_trusted_timestamps(child_capture)
                                    except Exception as e:
                                        self.logger.warning(f'Unable to get the trusted timestamps for the clild capture : {e}.')
                                to_return['children'].append(child_capture)  # type: ignore[union-attr]
                        except TimeoutError:
                            self.logger.info(f'Timeout error, took more than {max_capture_time}s. Unable to capture {url}.')
                            consecutive_errors += 1
                        except Exception as e:
                            self.logger.warning(f'Error while capturing child "{url}": {e}. {len(child_urls) - index - 1} more to go.')
                            consecutive_errors += 1
                        else:
                            consecutive_errors = 0
                            runtime = int(time.time() - start_time)
                            self.logger.info(f'Successfully captured child URL: {url} in {runtime}s. {len(child_urls) - index - 1} to go.')

                        if consecutive_errors >= 5:
                            # if we have more than 5 consecutive errors, the capture is most probably broken, breaking.
                            self.logger.warning('Got more than 5 consecutive errors while capturing children, breaking.')
                            self.errors.append("Got more than 5 consecutive errors while capturing children")
                            self.should_retry = True
                            break

                        try:
                            await page.go_back()
                        except PlaywrightTimeoutError:
                            self.logger.info('Go back timed out, it is probably not a big deal.')
                        except Exception as e:
                            self.logger.info(f'Unable to go back: {e}.')

        except PlaywrightTimeoutError as e:
            self.errors.append(f"The capture took too long - {e.message}")
            self.should_retry = True
        except TimeoutError:
            self.errors.append("Something in the capture took too long")
            self.should_retry = True
        except TargetClosedError as e:
            self.errors.append(f"The target was closed - {e}")
            self.should_retry = True
        except Error as e:
            # NOTE: there are a lot of errors that look like duplicates and they are triggered at different times in the process.
            # it is tricky to figure our which one should (and should not) trigger a retry. Below is our best guess and it will change over time.
            self._update_exceptions(e)
            self.errors.append(e.message)
            to_return['error_name'] = e.name
            # NOTE: e.name is generally (always?) "Error"
            if self._fatal_network_error(e) or self._fatal_auth_error(e) or self.fatal_browser_error(e):
                self.logger.info(f'Unable to process {url}: {e.name}')
            elif self._retry_network_error(e) or self._retry_browser_error(e):
                # this one sounds like something we can retry...
                self.logger.info(f'Issue with {url} (retrying): {e.message}')
                self.errors.append(f'Issue with {url}: {e.message}')
                self.should_retry = True
            else:
                # Unexpected ones
                self.logger.exception(f'Something went poorly with {url}: "{e.name}" - {e.message}')
        except PlaywrightCaptureException as e:
            # unrecoverable exeptions
            self.logger.warning(f'Unable to run capture: {e}')
            self.errors.append(f'Unable to run capture: {e}')
            raise e
        except Exception as e:
            # we may get a non-playwright exception to.
            # The ones we try to handle here should be treated as if they were.
            self.errors.append(str(e))
            if str(e) in ['Connection closed while reading from the driver']:
                self.logger.info(f'Issue with {url} (retrying): {e}')
                self.errors.append(f'Issue with {url}: {e}')
                self.should_retry = True
            else:
                raise e
        finally:
            # If page is None there, the capture failed badly, and there is nothing to do
            # the error message will be in the errors key.
            if not capturing_sub and page:
                await self._finalize_capture(
                    page=page,
                    to_return=to_return,
                )
        self.logger.debug('Capture done')
        return to_return

    async def _get_trusted_timestamps(self, capture_response: CaptureResponse) -> None:
        """Get trusted timestamps for the relevant values in the response"""
        if not self.tt_settings:
            self.logger.warning('The remote timestamper is not configured.')
            return None
        to_timestamp: dict[str, TimestampRequestBuilder] = {}
        if last_redirected_url := capture_response.get('last_redirected_url'):
            to_timestamp['last_redirected_url'] = TimestampRequestBuilder().data(last_redirected_url.encode())
        if har := capture_response.get('har'):
            to_timestamp['har'] = TimestampRequestBuilder().data(meteorjson.dumps(har))
        if storage := capture_response.get('storage'):
            to_timestamp['storage'] = TimestampRequestBuilder().data(meteorjson.dumps(storage))
        if frames := capture_response.get('frames'):
            to_timestamp['frames'] = TimestampRequestBuilder().data(meteorjson.dumps(frames))
        if html := capture_response.get('html'):
            to_timestamp['html'] = TimestampRequestBuilder().data(html.encode())
        if png := capture_response.get('png'):
            to_timestamp['png'] = TimestampRequestBuilder().data(png)
        if downloaded_filename := capture_response.get('downloaded_filename'):
            to_timestamp['downloaded_filename'] = TimestampRequestBuilder().data(downloaded_filename.encode())
        if downloaded_file := capture_response.get('downloaded_file'):
            to_timestamp['downloaded_file'] = TimestampRequestBuilder().data(downloaded_file)
        if video_filename := capture_response.get('video_filename'):
            to_timestamp['video_filename'] = TimestampRequestBuilder().data(video_filename.encode())
        if video_file := capture_response.get('video_file'):
            to_timestamp['video_file'] = TimestampRequestBuilder().data(video_file)
        # if potential_favicons := capture_response.get('potential_favicons'):
        #    to_timestamp['potential_favicons'] = TimestampRequestBuilder().data(potential_favicons)

        tt_requests: dict[str, TimeStampRequest] = {}
        for k, trb in to_timestamp.items():
            if h_algo := self.tt_settings.get('hash_algorithm'):
                trb.hash_algorithm(h_algo)
            tt_requests[k] = trb.build()

        trusted_timestamps: dict[str, bytes] = {}

        connector = None
        if self._proxy and self._proxy.get('server'):
            connector = ProxyConnector.from_url(self._proxy['server'])

        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            for k, tsr in tt_requests.items():
                async with session.post(self.tt_settings['url'], data=tsr.as_bytes(),
                                        headers={"Content-Type": "application/timestamp-query"}) as response:
                    try:
                        response.raise_for_status()
                    except aiohttp.ClientResponseError as e:
                        self.logger.warning(f'Unable to get Trusted Timestamp for {k}: {e}')
                        continue
                    trusted_timestamps[k] = await response.read()

        capture_response['trusted_timestamps'] = {k: b64encode(v).decode() for k, v in trusted_timestamps.items()}

    async def _failsafe_get_screenshot(self, page: Page) -> bytes:
        self.logger.debug("Capturing a screenshot of the full page.")
        try:
            async with timeout(15):
                return await page.screenshot(full_page=True, timeout=10000)
        except TimeoutError:
            self.logger.info("Screenshot of the full page got stuck, trying to scale it down.")
        except Error as e:
            self.logger.info(f"Capturing a screenshot of the full page failed, trying to scale it down: {e}")

        try:
            async with timeout(35):
                return await page.screenshot(full_page=True, scale="css", timeout=30000)
        except TimeoutError:
            self.logger.info("Screenshot of the full page got stuck, trying to get the current viewport only.")
        except Error as e:
            self.logger.info(f"Capturing a screenshot of the full page failed, trying to get the current viewport only: {e}")

        try:
            async with timeout(10):
                return await page.screenshot(scale="css", animations='disabled', caret='initial', timeout=5000)
        except TimeoutError as e:
            self.logger.info("Screenshot of the full page got stuck, unable to get any screenshot.")
            raise e
        except Error as e:
            self.logger.info(f"Unable to get any screenshot: {e}")
            raise e

    async def _safe_mouse_wheel(self, page: Page, delta_x_max: int, delta_y_max: int) -> None:
        # scroll a few times
        for _ in range(random.randint(2, 4)):
            if delta_x_max == 0:
                delta_x = 0
            else:
                delta_x = random.randint(int(delta_x_max / 2), delta_x_max)
            if delta_y_max == 0:
                delta_y = 0
            else:
                delta_y = random.randint(int(delta_y_max / 2), delta_y_max)
            try:
                # NOTE using page.mouse.wheel causes the instrumentation to fail, sometimes.
                # 2024-07-08: Also, it sometimes get stuck.
                async with timeout(5):
                    await page.mouse.wheel(delta_y=delta_y, delta_x=delta_x)
                self.logger.debug('Scrolled down.')
            except Error as e:
                self.logger.debug(f'Unable to scroll: {e}')
            except TimeoutError:
                self.logger.debug('Unable to scroll due to timeout')
            except (asyncio.CancelledError):
                self.logger.debug('Unable to scroll due to timeout, call canceled')
            await asyncio.sleep(random.uniform(0.5, 2.0))
        self.logger.debug('Done scrolling down.')

    async def _safe_wait(self, page: Page | Frame, force_max_wait_in_sec: int | None=None) -> None:
        max_wait: float
        try:
            if force_max_wait_in_sec is not None:
                max_wait = force_max_wait_in_sec
            else:
                max_wait = self._capture_timeout / self.__network_not_idle
            self.logger.debug(f'Waiting for network idle, max wait: {max_wait}s')
            max_wait *= 1000
            # If we don't have networkidle relatively quick, it's probably because we're playing a video.
            await page.wait_for_load_state('networkidle', timeout=max_wait)
        except PlaywrightTimeoutError:
            # Network never idle, keep going
            self.__network_not_idle += 1
            self.logger.debug(f'Timed out waiting for network idle, max wait: {max_wait}s')

    def __decode_datauri(self, parsed: tuple[str, str, bytes]) -> str | None:
        mime, mime_params, content = parsed
        charset = 'utf-8'
        if mime_params:
            # try to get charset
            if qs := parse_qs(mime_params):
                if charsets := qs.get('charset'):
                    try:
                        charset = codecs.lookup(charsets[0]).name
                    except LookupError:
                        charset = 'utf-8'
        if content:
            return unquote(content, encoding=charset)
        return None

    async def _failsafe_get_content(self, page: Frame) -> str | None:
        ''' The page might be changing for all kind of reason (generally a JS timeout).
        In that case, we try a few times to get the HTML.'''
        tries = 3
        while tries > 0:
            try:
                await page.wait_for_load_state(state="domcontentloaded", timeout=5)
            except (Error, TimeoutError):
                self.logger.debug('Frame not loaded yet, cannot get content.')
            else:
                try:
                    async with timeout(10):
                        return await page.content()
                except (Error, TimeoutError):
                    self.logger.debug('Unable to get page content, trying again.')
                    # The frame is loaded, if we get no content there, only retry one more time.
                    tries -= 1
                except Exception as e:
                    self.logger.warning(f'The Playwright Page is in a broken state (unable to get content): {e}.')
                    break
            tries -= 1
            if tries > 0:
                try:
                    await self._wait_for_random_timeout(page, 2)
                    await self._safe_wait(page, 2)
                except Exception as e:
                    self.logger.warning(f'The Playwright Page is in a broken state (unable to wait): {e}.')
                    break

        # got no content
        if page.url and page.url.strip() and page.url.strip().startswith('data'):
            self.logger.debug(f'Data URL in frame: {page.url}')
            # 2026-02-10: if the URL starts with data, we have a data URI, and possibly some content
            if parsed := self.__parse_data_uri(page.url):
                if content := self.__decode_datauri(parsed):
                    return content
                else:
                    self.logger.warning('No content: {page.url}')
            else:
                self.logger.warning('Attempted to get data URL content and failed: {page.url}')
        elif page.name and page.name.strip():
            # 2026-02-16: some frame names are full HTML blobs, with extra things. Better than nothing.
            return unquote(page.name)
        return None

    def _get_links_from_rendered_page(self, rendered_url: str, rendered_html: str) -> list[str]:
        def _sanitize(maybe_url: str) -> str | None:
            href = strip_html5_whitespace(maybe_url)
            href = safe_url_string(href)

            href = urljoin(rendered_url, href)

            href = canonicalize_url(href, keep_fragments=True)
            parsed = urlparse(href)
            if not parsed.netloc:
                return None
            return href

        urls: set[str] = set()
        try:
            soup = BeautifulSoup(rendered_html, "lxml")
        except Exception as e:
            self.logger.info(f'Unable to parse HTML: {e}')
            soup = BeautifulSoup(rendered_html, "html.parser")

        rendered_hostname = urlparse(rendered_url).hostname
        # The simple ones: the links.
        for a_tag in soup.find_all(["a", "area"]):
            href = a_tag.attrs.get("href")
            if not href:
                continue
            try:
                if href := _sanitize(href):
                    if not self.rendered_hostname_only:
                        urls.add(href)
                    elif rendered_hostname and urlparse(href).hostname == rendered_hostname:
                        urls.add(href)
            except ValueError as e:
                # unable to sanitize
                self.logger.warning(f'Unable to sanitize link: "{href}" - {e}')
        return sorted(urls - self._already_captured)

    async def _recaptcha_solver(self, page: Page) -> bool:
        try:
            framename = await page.locator("//iframe[@title='reCAPTCHA']").first.get_attribute("name")
            if not framename:
                return False
        except PlaywrightTimeoutError as e:
            self.logger.info(f'Captcha not ready: {e}')
            return False

        recaptcha_init_frame = page.frame(name=framename)

        if not recaptcha_init_frame:
            return False
        try:
            if await recaptcha_init_frame.get_by_role("checkbox", name="I'm not a robot").is_visible():
                await recaptcha_init_frame.get_by_role("checkbox", name="I'm not a robot").click()
            else:
                self.logger.info('Checkbox not visible.')
                return False
        except PlaywrightTimeoutError as e:
            self.logger.info(f'Checkbox never ready: {e}')
            return False

        await self._wait_for_random_timeout(page, random.randint(3, 6))
        try:
            if await recaptcha_init_frame.locator("//span[@id='recaptcha-anchor']").first.is_checked(timeout=5000):  # solved already
                return True
        except PlaywrightTimeoutError:
            self.logger.info('Need to solve the captcha.')

        possible_urls = ['https://google.com/recaptcha/api2/bframe?', 'https://google.com/recaptcha/enterprise/bframe?']
        for url in possible_urls:
            try:
                recaptcha_testframename = await page.locator(f"//iframe[contains(@src,'{url}')]").first.get_attribute("name")
                if recaptcha_testframename:
                    self.logger.debug(f'Got iframe with {url}')
                    break
            except PlaywrightTimeoutError:
                self.logger.debug(f'Unable to get iframe with {url}')
                continue
        else:
            self.logger.info('Unable to find iframe')
            return False

        main_frame = page.frame(name=recaptcha_testframename)
        if not main_frame:
            return False

        # click on audio challenge button
        await main_frame.get_by_role("button", name="Get an audio challenge").click()

        connector = None
        if self._proxy and self._proxy.get('server'):
            connector = ProxyConnector.from_url(self._proxy['server'])

        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            while True:
                try:
                    href = await main_frame.get_by_role("link", name="Alternatively, download audio as MP3").get_attribute("href")
                except Exception as e:
                    self.logger.warning(f'Google caught the browser as a robot, sorry: {e}')
                    return False
                if not href:
                    self.logger.warning('Unable to find download link for captcha.')
                    return False
                async with session.get(href, ssl=False) as response:
                    response.raise_for_status()
                    mp3_content = await response.read()
                with NamedTemporaryFile() as mp3_file, NamedTemporaryFile() as wav_file:
                    mp3_file.write(mp3_content)
                    AudioSegment.from_mp3(mp3_file.name).export(wav_file.name, format="wav")  # type: ignore[no-untyped-call]
                    recognizer = Recognizer()  # type: ignore[no-untyped-call]
                    recaptcha_audio = AudioFile(wav_file.name)  # type: ignore[no-untyped-call]
                    with recaptcha_audio as source:
                        audio = recognizer.record(source)  # type: ignore[no-untyped-call]
                    text = recognizer.recognize_google(audio)  # type: ignore[attr-defined]
                await main_frame.get_by_role("textbox", name="Enter what you hear").fill(text)
                await main_frame.get_by_role("button", name="Verify").click()
                await self._safe_wait(page, 5)
                await self._wait_for_random_timeout(page, random.randint(3, 6))
                try:
                    if await recaptcha_init_frame.locator("//span[@id='recaptcha-anchor']").first.is_checked(timeout=5000):
                        self.logger.info('Captcha solved successfully')
                        return True
                    elif await main_frame.get_by_role("textbox", name="Enter what you hear").is_editable(timeout=5000):
                        self.logger.info('Unable to find checkbox, needs to solve more captchas')
                except PlaywrightTimeoutError as e:
                    self.logger.info(f'Unexpected timeout: {e}')

    def _update_exceptions(self, exception: Error) -> None:
        if '\n' in exception.message:
            name, _ = exception.message.split('\n', maxsplit=1)
            if ' at ' in name:
                name, _ = name.split(' at ', maxsplit=1)
            elif '; ' in name:
                name, _ = name.split('; ', maxsplit=1)
            # This is kinda dirty.

            # The format changed in Playwright 1.43.0, the name of the method that failed is set before the exception itself.
            if ': ' in name:
                _, name = name.split(': ', maxsplit=1)
            exception._name = name.strip()
        else:
            # The format changed in Playwright 1.43.0, the name of the method that failed is set before the exception itself.
            if ': ' in exception.message:
                _, name = exception.message.split(': ', maxsplit=1)
            exception._name = name.strip()

    def _retry_browser_error(self, exception: Error) -> bool:
        if exception.name in [
            'Download is starting',
            'Connection closed',
            'Connection terminated unexpectedly',
            'Navigation interrupted by another one',
            'Navigation failed because page was closed!',
            'Target page, context or browser has been closed',
            'Peer failed to perform TLS handshake: A packet with illegal or unsupported version was received.',
            'Peer failed to perform TLS handshake: The TLS connection was non-properly terminated.',
            'Peer failed to perform TLS handshake: Error sending data: Connection reset by peer',
            'Peer failed to perform TLS handshake: Error receiving data: Connection reset by peer',
            'Peer sent fatal TLS alert: Handshake failed',
            'Peer sent fatal TLS alert: Internal error',
            'Peer sent fatal TLS alert: The server name sent was not recognized',
            'Load cannot follow more than 20 redirections',
            'Page crashed',
            'Target crashed',
            'Error receiving data: Connection reset by peer',
            'Internal SOCKSv5 proxy server error.',
            'Host unreachable through SOCKSv5 server.',
            'Connection to SOCKSv5 proxy server lost',
            'Operation was cancelled',
            'The URL can’t be shown',
            'Frame was detached',
            # JS stuff
            'TurnstileError: [Cloudflare Turnstile] Error: 300030.',
            # The browser barfed
            'Target page, context or browser has been closed',
            # Failed on the screenshot
            'Protocol error (Page.captureScreenshot): Unable to capture screenshot',
        ]:
            # Other errors, let's give it another shot
            return True
        elif exception.name and any(msg in exception.name for msg in ['is interrupted by another navigation to',
                                                                      'Page.bringToFront',
                                                                      'TypeError']):
            # Match on partial string with variable content
            return True
        return False

    def _retry_network_error(self, exception: Error) -> bool:
        if exception.name in [
                'HTTP/2 Error: NO_ERROR',
                'HTTP/2 Error: PROTOCOL_ERROR',
                'NS_BINDING_ABORTED',
                'NS_BINDING_CANCELLED_OLD_LOAD',
                'NS_ERROR_CORRUPTED_CONTENT',
                'NS_ERROR_DOCUMENT_NOT_CACHED',
                'NS_ERROR_NET_EMPTY_RESPONSE',
                'NS_ERROR_NET_ERROR_RESPONSE',
                'NS_ERROR_NET_PARTIAL_TRANSFER',
                'NS_ERROR_PARSED_DATA_CACHED',
                'net::ERR_HTTP2_PROTOCOL_ERROR',
                'net::ERR_CONNECTION_RESET',
                'net::ERR_EMPTY_RESPONSE',
                'net::ERR_INVALID_RESPONSE',
                'net::ERR_RESPONSE_HEADERS_TRUNCATED',
                'net::ERR_SSL_VERSION_OR_CIPHER_MISMATCH',
        ]:
            return True
        return False

    def fatal_browser_error(self, exception: Error) -> bool:
        if exception.name and any(msg in exception.name for msg in [
                'Error resolving',
                'Could not connect to',
                'Protocol error (Page.navigate): Cannot navigate to invalid URL']):
            return True
        return False

    def _fatal_network_error(self, exception: Error) -> bool:
        if exception.name in [
                'NS_ERROR_ABORT',
                'NS_ERROR_CONNECTION_REFUSED',
                'NS_ERROR_NET_INTERRUPT',
                'NS_ERROR_NET_RESET',
                'NS_ERROR_NET_TIMEOUT',
                'NS_ERROR_REDIRECT_LOOP',
                'NS_ERROR_UNEXPECTED',
                'NS_ERROR_UNKNOWN_HOST',
                'NS_ERROR_UNKNOWN_PROTOCOL',
                'net::ERR_ABORTED',
                'net::ERR_ADDRESS_UNREACHABLE',
                'net::ERR_CERT_VERIFIER_CHANGED',
                'net::ERR_CONNECTION_CLOSED',
                'net::ERR_CONNECTION_REFUSED',
                'net::ERR_CONNECTION_TIMED_OUT',
                'net::ERR_HTTP_RESPONSE_CODE_FAILURE',
                'net::ERR_INVALID_HTTP_RESPONSE',
                'net::ERR_INVALID_REDIRECT',
                'net::ERR_NAME_NOT_RESOLVED',
                'net::ERR_NETWORK_ACCESS_DENIED',
                'net::ERR_PROXY_CONNECTION_FAILED',
                'net::ERR_QUIC_PROTOCOL_ERROR',
                'net::ERR_SOCKET_NOT_CONNECTED',
                'net::ERR_SOCKS_CONNECTION_FAILED',
                'net::ERR_SSL_KEY_USAGE_INCOMPATIBLE',
                'net::ERR_SSL_PROTOCOL_ERROR',
                'net::ERR_SSL_UNRECOGNIZED_NAME_ALERT',
                'net::ERR_TIMED_OUT',
                'net::ERR_TOO_MANY_REDIRECTS',
                'net::ERR_UNSAFE_PORT',
                'SSL_ERROR_UNKNOWN',
                'SSL_ERROR_UNSUPPORTED_VERSION',
                'SEC_ERROR_REVOKED_CERTIFICATE',
        ]:
            return True
        return False

    def _fatal_auth_error(self, exception: Error) -> bool:
        if exception.name in [
                'net::ERR_INVALID_AUTH_CREDENTIALS',
                'net::ERR_BAD_SSL_CLIENT_AUTH_CERT',
                'net::ERR_CERT_DATE_INVALID',
                'net::ERR_UNEXPECTED_PROXY_AUTH',
        ]:
            # No need to retry, the credentials/certs are wrong/missing.
            return True
        return False

    async def _wait_for_random_timeout(self, page: Page | Frame, timeout: int) -> None:
        '''Instead of waiting for the exact same time, we wait +-500ms around the given time. The time is fiven in seconds for simplicity's sake.'''
        if timeout > 1000:
            self.logger.warning(f'The waiting time is too long {timeout}, we expect seconds, not miliseconds.')
            timeout = int(timeout / 1000)
        _wait_time = random.randrange(max(timeout * 1000 - 500, 500), max(timeout * 1000 + 500, 1000))
        await page.wait_for_timeout(_wait_time)

    async def make_frame_tree(self, frame: Frame) -> FramesResponse:
        if len(frame.name) > 70:
            f_name = f'{frame.name[:30]} [...] {frame.name[-30:]}'
        else:
            f_name = frame.name
        frame_id = f'{f_name}@{frame.url}'
        to_return: FramesResponse = {'name': frame.name, 'url': frame.url, 'content': ''}
        if frame.is_detached():
            self.logger.debug(f'{frame_id} is detached.')
            # can be a data url
            if frame.url and frame.url.strip() and frame.url.strip().startswith('data'):
                if parsed := self.__parse_data_uri(frame.url):
                    if content := self.__decode_datauri(parsed):
                        to_return['content'] = content
        else:
            to_return['content'] = await self._failsafe_get_content(frame)
            if frame.child_frames:
                all_children = await asyncio.gather(*[self.make_frame_tree(child) for child in frame.child_frames], return_exceptions=True)
                # separate exceptions vs. actual responses
                for e in [be for be in all_children if isinstance(be, BaseException)]:
                    self.logger.warning(f'Exception in {f_name}: {e}')

                to_return['children'] = [fc for fc in all_children if not isinstance(fc, BaseException)]

        if not to_return.get('content'):
            if frame.url in ['about:blank', 'about:srcdoc', '', None, 'chrome-error://chromewebdata/']:
                # too noisy in the warnings
                self.logger.debug(f'Got no content for {frame_id}.')
            else:
                self.logger.warning(f'Got no content for {frame_id}.')
        return to_return

    # Method copied from HAR2Tree
    def __parse_data_uri(self, uri: str) -> tuple[str, str, bytes] | None:
        if not uri.startswith('data:'):
            return None
        uri = uri[5:]
        if ';base64' in uri:
            mime, b64data = uri.split(';base64', 1)
            if not b64data or b64data[0] != ',':
                self.logger.warning(f'Unable to decode {b64data}: empty or missing leading ",".')
                return None
            b64data = b64data[1:].strip().replace('\n', '')
            if not re.fullmatch('[A-Za-z0-9+/]*={0,2}', b64data):
                self.logger.warning(f'Unable to decode {b64data}: invalid characters.')
                return None

            # At this point, we may have a slightly broken b64 entry that for some reason has a number of
            # data characters (everything up to the padding "=") that ends up being 1 more than a multiple of 4 (ex: "AAAAA")
            # it raises an exception: "Invalid base64-encoded string: number of data characters (5) cannot be 1 more than a multiple of 4".
            # b64decode('AA==') decodes to b'\x00' so let's just tack a "A" at te end of the string
            b64data = b64data.strip("=")
            if len(b64data) % 4 == 1:
                b64data += "A"

            if len(b64data) % 4:
                # Note: Too many = isn't a problem.
                b64data += "==="
            try:
                data = b64decode(b64data)
            except binascii.Error as e:
                self.logger.warning(f'Unable to decode {uri}: {e}')
                return None
        else:
            if ',' not in uri:
                self.logger.warning(f'Unable to decode {uri}, missing ","')
                return None
            mime, d = uri.split(',', 1)
            d = unquote_plus(d)
            data = d.encode()

        if mime:
            if ';' in mime:
                mime, mimeparams = mime.split(';', 1)
            else:
                mimeparams = ''
        else:
            mime = '[No mimetype given]'
            mimeparams = ''
        return mime, mimeparams, data

    # #### Manual favicon extractor, will be removed if/when Playwright supports getting the favicon.
    def __extract_favicons(self, rendered_content: str | bytes) -> tuple[set[str], set[bytes]] | None:
        if isinstance(rendered_content, bytes):
            rendered_content = str(from_bytes(rendered_content).best())
            if not rendered_content:
                return None
        soup = BeautifulSoup(rendered_content, 'lxml')
        all_icons = set()
        favicons_urls = set()
        favicons = set()
        # shortcut
        for shortcut in soup.find_all('link', rel='shortcut icon'):
            all_icons.add(shortcut)
        # icons
        for icon in soup.find_all('link', rel='icon'):
            all_icons.add(icon)

        for mask_icon in soup.find_all('link', rel='mask-icon'):
            all_icons.add(mask_icon)
        for apple_touche_icon in soup.find_all('link', rel='apple-touch-icon'):
            all_icons.add(apple_touche_icon)
        for msapplication in soup.find_all('meta', attrs={'name': 'msapplication-TileImage'}):  # msapplication-TileColor
            all_icons.add(msapplication)

        for tag in all_icons:
            if icon_url := tag.get('href'):
                if parsed_uri := self.__parse_data_uri(icon_url):
                    mime, mimeparams, favicon = parsed_uri
                    favicons.add(favicon)
                else:
                    # NOTE: This urn can be a path without the domain part. We need to urljoin
                    favicons_urls.add(icon_url)
            elif tag.get('name') == 'msapplication-TileImage':
                if icon_url := tag.get('content'):
                    if parsed_uri := self.__parse_data_uri(icon_url):
                        mime, mimeparams, favicon = parsed_uri
                        favicons.add(favicon)
                    else:
                        # NOTE: This urn can be a path without the domain part. We need to urljoin
                        favicons_urls.add(icon_url)
            else:
                self.logger.info(f'Not processing {tag}')
        return favicons_urls, favicons

    async def get_favicons(self, rendered_url: str, rendered_content: str) -> set[bytes]:
        """This method will be deprecated as soon as Playwright will be able to fetch favicons (https://github.com/microsoft/playwright/issues/7493).
        In the meantime, we try to get all the potential ones in this method.
        Method inspired by https://github.com/ail-project/ail-framework/blob/master/bin/lib/crawlers.py
        """
        async def __check_local_middleware(req: aiohttp.ClientRequest, handler: aiohttp.ClientHandlerType) -> aiohttp.ClientResponse:
            if self.only_global_lookup:
                public, message = self.__check_local_url(str(req.url))
                if public is False:
                    # got a local URL
                    self.logger.warning(f'Attempted to get a local favicon (in redirect): {message}')
                    raise aiohttp.ClientError(f'Attempted to get a local favicon (in redirect): {message}')
            return await handler(req)

        connector = None
        if self._proxy:
            # NOTE 2024-05-17: switch to async to fetch, the lib uses socks5h by default
            connector = ProxyConnector.from_url(self.__prepare_proxy_aiohttp(self._proxy))

        extracted_favicons = self.__extract_favicons(rendered_content)
        if not extracted_favicons:
            return set()
        to_fetch, to_return = extracted_favicons
        to_fetch.add('/favicon.ico')
        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            session.headers['user-agent'] = self._user_agent
            for u in to_fetch:
                try:
                    self.logger.debug(f'Attempting to fetch favicon from {u}.')
                    url_to_fetch = urljoin(rendered_url, u)
                    if url_to_fetch.startswith('/'):
                        self.logger.info(f'Landing page not valid, cannot get favicon: {rendered_url}')
                        continue
                    if url_to_fetch.startswith('blob'):
                        self.logger.warning(f'Cannot get a favicon from a blob URL: {url_to_fetch}')
                        continue

                    if self.only_global_lookup:
                        if url_to_fetch == "file:///favicon.ico":
                            # skip, no need to log that.
                            continue
                        public, message = self.__check_local_url(url_to_fetch)
                        if public is False:
                            # got a local URL
                            self.logger.warning(f'Attempted to get a local favicon: {message}')
                            continue
                    favicon = b''
                    if url_to_fetch in self._requests:
                        favicon = self._requests[url_to_fetch]
                    if not favicon:
                        async with session.get(url_to_fetch, ssl=False, middlewares=[__check_local_middleware]) as favicon_response:
                            favicon_response.raise_for_status()
                            favicon = await favicon_response.read()
                    if favicon:
                        m = self.magicdb.best_magic_buffer(favicon, None)
                        if not m.mime_type:
                            # empty, ignore
                            pass
                        elif m.mime_type.startswith('image'):
                            to_return.add(favicon)
                        elif m.mime_type.startswith('text'):
                            # Just ignore, it's probably a 404 page
                            pass
                        else:
                            self.logger.warning(f'Unexpected mimetype for favicon from {u}: {m.mime_type}')
                    self.logger.debug(f'Done with favicon from {u}.')
                except aiohttp.ClientError as e:
                    self.logger.debug(f'Unable to fetch favicon from {u}: {e}')
                except Exception as e:
                    self.logger.info(f'Unexpectedly unable to fetch favicon from {u}: {e}')
        return to_return

    # END FAVICON EXTRACTOR

    # ##### Run DNS resolution over socks5 proxy #####
    # This is only use when the capture is done over a socks5 proxy, and not on a .onion / .i2p
    # We get the HAR file, iterate over the entries an update the IPs

    async def socks5_resolver(self, harfile: dict[str, Any]) -> None:
        if not self._proxy:
            raise InvalidPlaywrightParameter('Proxy required for socks5_resolver.')

        resolver = Socks5Resolver(logger=self.logger,
                                  socks5_proxy=self._proxy['server'],
                                  dns_resolver=self.socks5_dns_resolver)
        # get all the hostnames from the HAR file
        hostnames = set()
        for entry in harfile['log']['entries']:
            if entry['request']['url']:
                parsed = urlparse(entry['request']['url'])
                if (parsed.hostname
                        and not parsed.hostname.endswith('onion')
                        and not parsed.hostname.endswith('i2p')):
                    hostnames.add(parsed.hostname)
        # use the same technique as in lookyloo to resolve many domains in parallel
        semaphore = asyncio.Semaphore(30)
        all_requests = [resolver.resolve(hostname, semaphore) for hostname in hostnames]
        await asyncio.gather(*all_requests, return_exceptions=True)
        self.logger.debug('Resolved all domains through the proxy.')
        for entry in harfile['log']['entries']:
            if entry['request']['url']:
                parsed = urlparse(entry['request']['url'])
                if parsed.netloc and not parsed.netloc.endswith('onion'):
                    answer = resolver.get_cache(parsed.netloc)
                    if answer:
                        entry['serverIPAddress'] = {str(b) for b in answer}.pop()
        self.logger.debug('Done updating HAR file')
