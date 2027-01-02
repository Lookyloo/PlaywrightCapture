# Playwright Capture

Simple replacement for [splash](https://github.com/scrapinghub/splash) using [playwright](https://github.com/microsoft/playwright-python).

# Install

```bash
pip install playwrightcapture
```

# Important security note (blind SSRFs)

1. Playwright resolves the 3xx redirects without allowing us to check / intercept them before the bowser rendering, [by design](https://playwright.dev/python/docs/network#redirects).
2. Using [`fetch`](https://playwright.dev/python/docs/api/class-route#route-fetch) with `max_redirects` to 0 will block every redirects (including the ones we want), breaking many captures.
3. Using [`fetch`](https://playwright.dev/python/docs/api/class-route#route-fetch) with no parameters let the redirects fire (including SSRFs), but we could check if the response is
   landing on a URL we accept, and force-fail the capture otherwise (not exposing the internal ressources). But then the redirects are missing from the HAR (also [by design](https://github.com/microsoft/playwright/issues/44867#issuecomment-7850237999)), which defeat the tools purpose.

It is therefore very important that you only use this library either on websites you trust (unlikely), or make sure the machine the library runs on
doesn't have access to any internal resources you don't want to see in the HAR of the capture / screenshot.

The simplest way to triger a blind SSRF is to capture a URL where the (malicious) webserver responds with a HTTP Header `Location <target>`,
where `<target>` is the internally reachable service you need to make sure the machine you run the tool on cannot reach.

# Usage

A very basic example:

```python
from playwrightcapture import Capture
from lookyloo_models import CaptureSettings

capture_settings = CaptureSettings(url='google.com')

async with Capture(capture_settings=capture_settings) as capture:
    await capture.initialize_context()
    entries = await capture.capture_page(max_depth_capture_time=90)
```

Entries is a dictionaries that contains (if all goes well) the HAR, the screenshot, all the cookies of the session, the URL as it is in the browser at the end of the capture, and the full HTML page as rendered.


# reCAPTCHA bypass

No blackmagic, it is just a reimplementation of a [well known technique](https://github.com/NikolaiT/uncaptcha3)
as implemented [there](https://github.com/Binit-Dhakal/Google-reCAPTCHA-v3-solver-using-playwright-python),
and [there](https://github.com/embium/solverecaptchas).

This modules will try to bypass reCAPTCHA protected websites if you install it this way:

```bash
pip install playwrightcapture[recaptcha]
```

This will install `requests`, `pydub` and `SpeechRecognition`. In order to work, `pydub`
requires `ffmpeg` or `libav`, look at the [install guide ](https://github.com/jiaaro/pydub#installation)
for more details.
`SpeechRecognition` uses the Google Speech Recognition API to turn the audio file into text (I hope you appreciate the irony).
