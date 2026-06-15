# Website Tester

A simple Python CLI tool for testing websites, checking availability, validating content, and auditing links.

## Install

```bash
pip install -e .
```

## Usage

```bash
webtest check https://example.com
webtest validate https://example.com --contains "Example Domain"
webtest links https://example.com
webtest audit https://example.com
webtest discover https://example.com
webtest admin https://example.com
webtest vuln https://example.com
webtest exploit https://example.com
webtest bypass https://example.com
webtest ports https://example.com --ports 80,443
webtest screenshot https://example.com --output example.png
webtest test https://example.com https://example.org
webtest test --file urls.txt
```

### Screenshot support
Install the optional dependency before using `screenshot`:

```bash
py -m pip install playwright
py -m playwright install chromium
```

### Batch test file format
Create `urls.txt` with one URL per line:

```text
https://example.com
https://example.org
```

### Akuzi WebTester UI
Run the GUI-style interface from the command line:

```bash
akuzi-webtester run
```

You can also pass options directly:

```bash
akuzi-webtester run --command check --url https://example.com
akuzi-webtester run --command validate --url https://example.com --contains "Example Domain"
akuzi-webtester run --command screenshot --url https://example.com --output example.png
akuzi-webtester run --command bypass --url https://example.com
akuzi-webtester run --command test --url https://example.com --contains "Example Domain"
```
