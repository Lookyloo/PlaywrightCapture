# Playwright Capture

Simple replacement for [splash](https://github.com/scrapinghub/splash) using [playwright](https://github.com/microsoft/playwright-python).

# Install

```bash
pip install playwrightcapture
```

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


## Interactive batches

After `page = await capture.setup_page_capture()`, call
`actions = capture.get_page_actions(page, validate_url)` before
`await capture.open_page(page)`. The asynchronous `validate_url(url)` callback
should raise `ValueError` for destinations disallowed by your application.

```python
from lookyloo_models import InteractiveBatch

batch = InteractiveBatch.model_validate({"commands": [
    {"action": "get_html"},
    {"action": "screenshot_element", "selector": "h1"}
]})
html, png = await actions.execute_batch(batch)
```

Reuse the same actions object for subsequent batches and serialize calls on
that page. The image listener reads each response body once. Live image lookups
use source and redirect URLs for the current document. Navigation clears these
lookups while favicon discovery retains recognized images across the capture.
Screenshots use CSS pixels, with element click offsets
measured from the PNG's top-left corner. On failure, `BatchError.results`
holds completed results and `failed_index` identifies the failed step.
Finalize with `await capture.capture_page(page=page, current_page_only=True,
max_depth_capture_time=90)` once interaction ends.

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
