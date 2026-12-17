# CurlCraft - cURL Command Importer

> A Burp Suite extension that **imports** a cURL command (for example from your browser's "Copy as cURL"), builds the matching HTTP request, and sends it to Repeater or Intruder with one click.
>
> It does not generate cURL commands. It turns an existing cURL command into a Burp request.

![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Community%20%7C%20Professional-orange)
![Language](https://img.shields.io/badge/Language-Python%20%28Jython%202.7%29-blue)
![License](https://img.shields.io/badge/License-MIT-green)

---

## What It Does

CurlCraft adds a dedicated tab to Burp Suite where you can paste any cURL command — regardless of API type — and instantly send it to Repeater or Intruder without manually rebuilding the request.

---

## Supported Request Types

| Type | Example |
|---|---|
| REST / JSON | `curl -X POST ... -H 'Content-Type: application/json' -d '{...}'` |
| SOAP / XML | `curl -X POST ... -H 'SOAPAction: ...' --data-raw '<soap:Envelope>...'` |
| GraphQL | `curl -X POST ... -d '{"query":"{ users { id } }"}'` |
| URL-encoded form | `curl -X POST ... -d 'user=admin&pass=secret'` |
| Multipart / file upload | `curl -F 'file=@/path/to/file.txt'` (files up to 1 MB) |
| Basic Auth | `curl -u admin:secret ...` (auto-converts to Authorization header) |
| ANSI-C quoting | `curl -H $'Content-Type: application/json' ...` |
| `--json` flag | `curl --json '{"key":"value"}' ...` (curl 7.82+) |

---

## Features

- **API-type agnostic parser** — handles all cURL quoting styles and flag variants
- **Native Burp message editor for the Raw Request** — search, Raw/Hex views and Inspector, like everywhere else in Burp
- **Summary tab** — host, port, protocol, method, content-type, body size and warnings, in Burp's native text editor
- **Body tab** — the request body on its own, with byte count, in Burp's native text editor
- **Smart validation** — warns on invalid JSON bodies, Content-Length mismatches, wrong port/scheme combinations, and `-F @file` uploads that are missing or over 1 MB
- **Responsive UI** — parsing, request building and file reads run in the background, and input checks are debounced, so large commands don't freeze Burp
- **Correct byte handling** — UTF-8 bodies and binary `-F @file` uploads are sent byte-for-byte with the right Content-Length
- **Send to Repeater** — sequential tab naming (CurlCraft #1, #2, ...)
- **Send to Intruder** — ready for payload fuzzing
- **Import File** — load a cURL command from a `.txt` file (max 1 MB)
- **Editable tab name** — customise the Repeater tab label before sending
- **Counter reset** — restart numbering without reloading the extension
- **Buttons disabled until input** — greyed out until a cURL command is pasted, then colour-coded

---

## Requirements

| Requirement | Detail |
|---|---|
| Burp Suite | Community or Professional (any recent version) |
| Jython | Standalone JAR 2.7.x |

### Install Jython

1. Download the **Jython Standalone JAR** from https://www.jython.org/download
2. In Burp Suite go to **Extensions > Extension settings > Python environment**
3. Under **Location of Jython standalone JAR file** click **Select file** and choose the downloaded JAR

---

## Installation

### From the BApp Store *(once approved)*

1. Open Burp Suite
2. Go to **Extensions > BApp Store**
3. Search for **CurlCraft - cURL Importer**
4. Click **Install**

### Manual Installation

1. Download `CurlCraft.py` from this repository
2. Open Burp Suite
3. Go to **Extensions > Installed > Add**
4. Set **Extension type** to **Python**
5. Click **Select file** and choose `CurlCraft.py`
6. Click **Next** — the **CurlCraft** tab will appear in the Burp top navigation

---

## Usage

1. In your browser DevTools, right-click any request and choose **Copy as cURL**
2. Switch to the **CurlCraft** tab in Burp Suite
3. Paste the cURL command into the input area
4. The action buttons will activate automatically
5. Click **Parse & Preview** to inspect the request first, or go straight to:
   - **Send to Repeater** — opens the request in a new numbered Repeater tab
   - **Send to Intruder** — opens the request in Intruder ready for fuzzing

---

## Example cURL Commands to Test

**REST POST with JSON body**
```bash
curl -X POST https://jsonplaceholder.typicode.com/posts \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.test' \
  -d '{"title":"CurlCraft","body":"Test","userId":1}'
```

**SOAP request**
```bash
curl -X POST https://www.dataaccess.com/webservicesserver/NumberConversion.wso \
  -H 'Content-Type: text/xml; charset=utf-8' \
  -H 'SOAPAction: "NumberToWords"' \
  --data-raw '<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><NumberToWords xmlns="http://www.dataaccess.com/webservicesserver/"><ubiNum>42</ubiNum></NumberToWords></soap:Body></soap:Envelope>'
```

**GraphQL**
```bash
curl -X POST https://countries.trevorblades.com/graphql \
  -H 'Content-Type: application/json' \
  -d '{"query":"{ countries { name capital } }"}'
```

---

## Output Tab Reference

| Tab | Content |
|---|---|
| **Summary** | Protocol, host, port, method, path, content-type, body size, warnings |
| **Raw Request** | Full HTTP/1.1 request in Burp's native message editor |
| **Body** | Request body only, with byte count in the tab label |

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

## Changelog

### 1.0.1
- Renamed to **CurlCraft - cURL Importer** to make clear that it imports cURL commands
- Raw Request tab now uses Burp's native message editor (search, Raw/Hex, Inspector)
- Summary and Body tabs now use Burp's native text editor
- `-F 'field=@file'` uploads over 1 MB are skipped, with a warning in the Summary tab
- Input checks are debounced; parsing, request building and file reads run in a background `SwingWorker`
- Fixed UTF-8 and binary bodies (Content-Length and bytes now match exactly)
- Fixed the Content-Length mismatch warning, which never fired before
- Turned off soft wrap in the input box, so pasting very long single-line commands no longer freezes Burp

### 1.0.0
- First release
