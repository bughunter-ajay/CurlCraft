# -*- coding: utf-8 -*-
# =============================================================================
# CurlCraft - cURL Command Importer  (Burp Suite Extension)  v1.0.1
# Language : Python (Jython 2.7)
#
# What it does:
#   Takes a cURL command (e.g. from the browser's "Copy as cURL"), builds the
#   equivalent raw HTTP request, and sends it to Burp Repeater or Intruder.
#
# Installation:
#   Extensions -> Installed -> Add -> Extension type: Python -> select this file
#   Requires the Jython standalone JAR set in Extensions -> Extension settings
#
# Features:
#   - REST/JSON, SOAP/XML, GraphQL, multipart/form-data, URL-encoded
#   - ANSI-C $'...' quoting, --json flag (curl 7.82+)
#   - Raw Request preview in Burp's native message editor
#     (search, raw/hex views, Inspector)
#   - Summary and Body tabs in Burp's native text editor
#   - Validation warnings (invalid JSON, Content-Length, port/scheme, files)
#   - Send to Repeater / Intruder, Import cURL from a .txt file
#   - Editable Repeater tab name with sequential auto-counter + reset
#   - Parsing, formatting and file reads run off the Swing UI thread
# =============================================================================

import re
import os
import json
import base64
import random
import string
from urlparse import urlparse

from burp import IBurpExtender, ITab, IExtensionStateListener

from java.awt import BorderLayout, Dimension, Font, Color, FlowLayout
from java.awt.event import ActionListener
from java.lang import Throwable
from javax.swing import (
    JPanel, JButton, JTextArea, JScrollPane, JLabel, JTextField, JSplitPane,
    BorderFactory, JOptionPane, JTabbedPane, SwingUtilities, SwingWorker,
    BoxLayout, JFileChooser, Timer
)
from javax.swing.border import TitledBorder
from javax.swing.event import DocumentListener
from javax.swing.filechooser import FileNameExtensionFilter


EXTENSION_NAME = "CurlCraft - cURL Importer"
TAB_CAPTION    = "CurlCraft"
REPEATER_PREFIX = "CurlCraft"

# Shared size cap for anything read from disk: imported .txt files and
# files referenced with -F 'field=@/path'.
MAX_FILE_BYTES = 1 * 1024 * 1024   # 1 MB

# Delay after the last keystroke before the input state is re-evaluated.
INPUT_DEBOUNCE_MS = 250

SUMMARY_PLACEHOLDER = "[ Parse a cURL command to see the summary here. ]"
BODY_PLACEHOLDER    = "[ Body will appear here after parsing. ]"
STATUS_IDLE         = "Paste a cURL command above to get started."

COLOR_DISABLED_BG = Color(210, 210, 210)
COLOR_DISABLED_FG = Color(150, 150, 150)
COLOR_IDLE        = Color(120, 120, 120)
COLOR_OK          = Color(40, 140, 40)
COLOR_ERR         = Color(180, 30, 30)


def _to_bytes(value):
    """Return a byte string (Jython str). Text is encoded as UTF-8."""
    if value is None:
        return ""
    if isinstance(value, unicode):
        return value.encode("utf-8")
    return str(value)


def _error_text(err):
    """Readable message for a Python or Java exception."""
    if isinstance(err, Throwable):
        return err.getMessage() or err.toString()
    try:
        msg = unicode(err)
    except Exception:
        msg = repr(err)
    return msg or err.__class__.__name__


# =============================================================================
# Background work: runs `work` off the EDT, then calls back on the EDT.
# =============================================================================
class BackgroundTask(SwingWorker):
    def __init__(self, work, on_success, on_error, on_finally=None):
        SwingWorker.__init__(self)
        self._work       = work
        self._on_success = on_success
        self._on_error   = on_error
        self._on_finally = on_finally
        self._result     = None
        self._error      = None

    def doInBackground(self):
        try:
            self._result = self._work()
        except Exception as e:
            self._error = e
        except Throwable as t:
            self._error = t
        return None

    def done(self):
        # Runs on the Event Dispatch Thread.
        try:
            if self._error is not None:
                self._on_error(self._error)
            else:
                self._on_success(self._result)
        finally:
            if self._on_finally is not None:
                self._on_finally()


# =============================================================================
# Input listener: every edit only restarts a timer (debounce). The real
# check runs once typing pauses for INPUT_DEBOUNCE_MS.
# =============================================================================
class CurlInputListener(DocumentListener):
    def __init__(self, timer):
        self._timer = timer

    def insertUpdate(self, e):
        self._timer.restart()

    def removeUpdate(self, e):
        self._timer.restart()

    def changedUpdate(self, e):
        # Attribute changes only; the text did not change.
        pass


class InputSettledAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, event):
        self.ext._refresh_input_state()


# =============================================================================
# Result of parsing + formatting a cURL command (built off the EDT)
# =============================================================================
class Analysis(object):
    def __init__(self, parsed, raw_bytes, java_request, warnings,
                 summary_bytes, body_bytes):
        self.parsed        = parsed
        self.raw_bytes     = raw_bytes       # byte str of the full request
        self.java_request  = java_request    # byte[] for Burp
        self.warnings      = warnings
        self.summary_bytes = summary_bytes   # byte[] for the Summary editor
        self.body_bytes    = body_bytes      # byte[] for the Body editor


# =============================================================================
# BurpExtender
# =============================================================================
class BurpExtender(IBurpExtender, ITab, IExtensionStateListener):

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks   = callbacks
        self._helpers     = callbacks.getHelpers()
        self._tab_counter = 1
        self._last_parsed = None
        self._has_input   = False
        self._busy        = False
        self._input_timer = None

        callbacks.setExtensionName(EXTENSION_NAME)
        callbacks.registerExtensionStateListener(self)
        SwingUtilities.invokeLater(self._build_ui)
        print("[*] %s loaded." % EXTENSION_NAME)

    def extensionUnloaded(self):
        if self._input_timer is not None:
            self._input_timer.stop()
        print("[*] %s unloaded." % EXTENSION_NAME)

    # ------------------------------------------------------------------
    # Build UI (runs on the EDT)
    # ------------------------------------------------------------------
    def _build_ui(self):
        self._main_panel = JPanel(BorderLayout(6, 6))
        self._main_panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8))

        # -- Header ------------------------------------------------------
        title = JLabel(EXTENSION_NAME)
        title.setFont(Font("SansSerif", Font.BOLD, 18))
        title.setForeground(Color(255, 102, 0))
        sub = JLabel("Paste a cURL command (REST, SOAP/XML, GraphQL, multipart). "
                     "CurlCraft builds the HTTP request and sends it to "
                     "Repeater or Intruder.")
        sub.setFont(Font("SansSerif", Font.PLAIN, 11))
        sub.setForeground(Color(100, 100, 100))
        hdr = JPanel(BorderLayout())
        hdr.add(title, BorderLayout.NORTH)
        hdr.add(sub,   BorderLayout.SOUTH)
        hdr.setBorder(BorderFactory.createEmptyBorder(0, 0, 4, 0))

        # -- cURL input --------------------------------------------------
        self._curl_input = JTextArea()
        self._curl_input.setFont(Font("Monospaced", Font.PLAIN, 12))
        # No soft wrap: Swing's wrapping of one very long line (e.g. a large
        # JSON body from "Copy as cURL") takes seconds and freezes the UI.
        self._curl_input.setLineWrap(False)
        self._curl_input.setToolTipText(
            "Paste your cURL command here. Multi-line (backslash "
            "continuation) and $'...' ANSI-C quoting are supported."
        )

        self._input_timer = Timer(INPUT_DEBOUNCE_MS, InputSettledAction(self))
        self._input_timer.setRepeats(False)
        self._curl_input.getDocument().addDocumentListener(
            CurlInputListener(self._input_timer))

        in_scroll = JScrollPane(self._curl_input)
        in_scroll.setBorder(BorderFactory.createTitledBorder(
            BorderFactory.createLineBorder(Color(180, 180, 180)),
            "cURL Command Input",
            TitledBorder.LEFT, TitledBorder.TOP,
            Font("SansSerif", Font.BOLD, 11)
        ))
        in_scroll.setPreferredSize(Dimension(800, 180))

        # -- Output tabs (Summary / Raw Request / Body) ------------------
        # All three use Burp's native editors.
        self._tabs = JTabbedPane()

        self._summary_editor = self._callbacks.createTextEditor()
        self._summary_editor.setEditable(False)
        self._tabs.addTab("Summary", self._summary_editor.getComponent())

        self._request_editor = self._callbacks.createMessageEditor(None, False)
        self._tabs.addTab("Raw Request", self._request_editor.getComponent())

        self._body_editor = self._callbacks.createTextEditor()
        self._body_editor.setEditable(False)
        self._tabs.addTab("Body", self._body_editor.getComponent())

        self._tabs.setPreferredSize(Dimension(800, 300))
        self._reset_outputs()

        # -- Split pane --------------------------------------------------
        split = JSplitPane(JSplitPane.VERTICAL_SPLIT, in_scroll, self._tabs)
        split.setResizeWeight(0.35)
        split.setDividerSize(5)

        # -- South controls ----------------------------------------------
        south = JPanel()
        south.setLayout(BoxLayout(south, BoxLayout.Y_AXIS))

        # Row 1: Tab name + counter reset
        tab_row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))
        tab_row.add(JLabel("Repeater Tab Name:"))
        self._tab_name_field = JTextField("%s #1" % REPEATER_PREFIX, 18)
        self._tab_name_field.setFont(Font("Monospaced", Font.PLAIN, 12))
        tab_row.add(self._tab_name_field)
        self._counter_label = JLabel("  (next: #1)")
        self._counter_label.setFont(Font("SansSerif", Font.PLAIN, 11))
        self._counter_label.setForeground(COLOR_IDLE)
        tab_row.add(self._counter_label)
        reset_btn = JButton("Reset Counter")
        reset_btn.setToolTipText("Reset the auto-counter back to 1.")
        reset_btn.addActionListener(ResetCounterAction(self))
        tab_row.add(reset_btn)
        south.add(tab_row)

        # Row 2: Action buttons
        btn_row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))
        btn_specs = [
            ("_parse_btn",    "Parse & Preview",  "Parse cURL and populate all preview tabs.",
             ParseAction,        Color(30, 100, 200)),
            ("_repeater_btn", "Send to Repeater", "Send the parsed request to Burp Repeater.",
             SendRepeaterAction, Color(255, 102, 0)),
            ("_intruder_btn", "Send to Intruder", "Send to Burp Intruder.",
             SendIntruderAction, Color(120, 0, 200)),
        ]
        self._action_buttons = []
        for attr, label, tip, action_cls, en_bg in btn_specs:
            btn = JButton(label)
            btn.setToolTipText(tip)
            btn.setOpaque(True)
            btn.setFont(Font("SansSerif", Font.BOLD, 12))
            btn.addActionListener(action_cls(self))
            setattr(self, attr, btn)
            btn_row.add(btn)
            self._action_buttons.append((btn, en_bg, Color.WHITE))
        self._apply_button_state()

        sep = JLabel("  |  ")
        sep.setForeground(Color(180, 180, 180))
        btn_row.add(sep)

        self._import_btn = JButton("Import File")
        self._import_btn.setToolTipText("Load a cURL command from a .txt file (max 1 MB).")
        self._import_btn.addActionListener(ImportAction(self))
        btn_row.add(self._import_btn)

        self._clear_btn = JButton("Clear")
        self._clear_btn.setToolTipText("Clear the input and all preview panes.")
        self._clear_btn.addActionListener(ClearAction(self))
        btn_row.add(self._clear_btn)
        south.add(btn_row)

        # Row 3: Status bar
        self._status = JLabel()
        self._status.setFont(Font("SansSerif", Font.PLAIN, 11))
        self.set_status_idle()
        stat_row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 1))
        stat_row.add(self._status)
        south.add(stat_row)

        # -- Assemble ----------------------------------------------------
        self._main_panel.add(hdr,   BorderLayout.NORTH)
        self._main_panel.add(split, BorderLayout.CENTER)
        self._main_panel.add(south, BorderLayout.SOUTH)

        self._callbacks.customizeUiComponent(self._main_panel)
        self._callbacks.addSuiteTab(self)

    # ------------------------------------------------------------------
    # ITab
    # ------------------------------------------------------------------
    def getTabCaption(self):
        return TAB_CAPTION

    def getUiComponent(self):
        return self._main_panel

    # ------------------------------------------------------------------
    # Input state (called by the debounce timer, on the EDT)
    # ------------------------------------------------------------------
    def _refresh_input_state(self):
        has_input = len(self._curl_input.getText().strip()) > 0
        if has_input == self._has_input:
            return
        self._has_input = has_input
        self._apply_button_state()
        if self._busy:
            return
        if has_input:
            self.set_status("Ready to parse or send.", ok=True)
        else:
            self.set_status_idle()

    def _apply_button_state(self):
        enabled = self._has_input and not self._busy
        for btn, en_bg, en_fg in self._action_buttons:
            btn.setEnabled(enabled)
            btn.setBackground(en_bg if enabled else COLOR_DISABLED_BG)
            btn.setForeground(en_fg if enabled else COLOR_DISABLED_FG)

    def _set_busy(self, busy):
        self._busy = busy
        self._import_btn.setEnabled(not busy)
        self._clear_btn.setEnabled(not busy)
        self._apply_button_state()

    # ------------------------------------------------------------------
    # Status bar
    # ------------------------------------------------------------------
    def set_status(self, msg, ok=True):
        self._status.setText("  " + msg)
        self._status.setForeground(COLOR_OK if ok else COLOR_ERR)

    def set_status_idle(self):
        self._status.setText("  " + STATUS_IDLE)
        self._status.setForeground(COLOR_IDLE)

    # ------------------------------------------------------------------
    # Run work in the background with the action buttons locked
    # ------------------------------------------------------------------
    def run_in_background(self, busy_msg, work, on_success, on_error):
        if self._busy:
            return
        self._set_busy(True)
        self.set_status(busy_msg, ok=True)
        BackgroundTask(work, on_success, on_error,
                       lambda: self._set_busy(False)).execute()

    # ------------------------------------------------------------------
    # Parse + format (runs OFF the EDT; touches no Swing components)
    # ------------------------------------------------------------------
    def analyse(self, raw_text):
        if not raw_text or not raw_text.strip():
            raise ValueError("Input is empty. Please paste a cURL command.")
        parsed    = CurlParser().parse(raw_text)
        raw_bytes = build_raw_http(parsed)
        warnings  = validate_parsed(parsed)
        summary   = build_summary(parsed, warnings)
        body      = parsed.body if parsed.body else "(no body)"
        return Analysis(
            parsed, raw_bytes,
            self._helpers.stringToBytes(raw_bytes),
            warnings,
            self._helpers.stringToBytes(_to_bytes(summary)),
            self._helpers.stringToBytes(body),
        )

    @staticmethod
    def check_target(parsed):
        if not parsed.host:
            raise ValueError("Host is empty. Check the URL contains http:// or https://.")
        if not (1 <= parsed.port <= 65535):
            raise ValueError("Port %r is not in the valid range 1-65535." % parsed.port)

    # ------------------------------------------------------------------
    # Output panes (EDT)
    # ------------------------------------------------------------------
    def show_analysis(self, a):
        self._last_parsed = a.parsed
        self._summary_editor.setText(a.summary_bytes)
        self._request_editor.setMessage(a.java_request, True)
        self._body_editor.setText(a.body_bytes)
        if a.parsed.body:
            self._tabs.setTitleAt(2, "Body (%d B)" % len(a.parsed.body))
        else:
            self._tabs.setTitleAt(2, "Body")

    def show_parse_error(self, err):
        self._summary_editor.setText(self._helpers.stringToBytes(
            _to_bytes(u"[ PARSE ERROR ]\n\n" + _error_text(err))))
        self._tabs.setSelectedIndex(0)

    def _reset_outputs(self):
        self._summary_editor.setText(self._helpers.stringToBytes(SUMMARY_PLACEHOLDER))
        self._request_editor.setMessage(self._helpers.stringToBytes(""), True)
        self._body_editor.setText(self._helpers.stringToBytes(BODY_PLACEHOLDER))
        self._tabs.setTitleAt(2, "Body")
        self._last_parsed = None

    # ------------------------------------------------------------------
    # Repeater tab caption / counter (EDT)
    # ------------------------------------------------------------------
    def current_tab_caption(self):
        caption = self._tab_name_field.getText().strip()
        return caption or "%s #%d" % (REPEATER_PREFIX, self._tab_counter)

    def advance_tab_counter(self):
        self._tab_counter += 1
        self._tab_name_field.setText("%s #%d" % (REPEATER_PREFIX, self._tab_counter))
        self._counter_label.setText("  (next: #%d)" % self._tab_counter)

    def reset_tab_counter(self):
        self._tab_counter = 1
        self._tab_name_field.setText("%s #1" % REPEATER_PREFIX)
        self._counter_label.setText("  (next: #1)")


def _target_label(parsed):
    return "%s://%s:%d" % ("https" if parsed.is_https else "http",
                           parsed.host, parsed.port)


# =============================================================================
# Action Listeners (actionPerformed runs on the EDT; heavy work is handed
# to BackgroundTask)
# =============================================================================

class ParseAction(ActionListener):
    def __init__(self, ext): self.ext = ext

    def actionPerformed(self, event):
        ext = self.ext
        raw = ext._curl_input.getText()

        def on_success(a):
            ext.show_analysis(a)
            ext._tabs.setSelectedIndex(1)
            p = a.parsed
            msg = "Parsed OK  |  %s  %s%s" % (p.method, _target_label(p), p.path[:50])
            if a.warnings:
                msg += "  [%d warning(s) - see Summary]" % len(a.warnings)
            ext.set_status(msg, ok=not a.warnings)

        def on_error(err):
            ext.show_parse_error(err)
            ext.set_status("Parse error: " + _error_text(err), ok=False)

        ext.run_in_background("Parsing...", lambda: ext.analyse(raw),
                              on_success, on_error)


class _SendAction(ActionListener):
    """Parse in the background, then hand the request to a Burp tool."""
    TOOL = ""

    def __init__(self, ext): self.ext = ext

    def send(self, a):
        raise NotImplementedError

    def actionPerformed(self, event):
        ext = self.ext
        raw = ext._curl_input.getText()

        def work():
            a = ext.analyse(raw)
            ext.check_target(a.parsed)
            return a

        def on_success(a):
            ext.show_analysis(a)
            try:
                self.send(a)
            except Exception as e:
                on_error(e)
                return
            except Throwable as t:
                on_error(t)
                return
            ext.set_status("Sent to %s  |  %s  [%s]" % (
                self.TOOL, _target_label(a.parsed), a.parsed.method), ok=True)

        def on_error(err):
            ext.show_parse_error(err)
            ext.set_status("%s error: %s" % (self.TOOL, _error_text(err)), ok=False)
            JOptionPane.showMessageDialog(
                ext._main_panel,
                "Failed to send to %s:\n\n%s" % (self.TOOL, _error_text(err)),
                "Error", JOptionPane.ERROR_MESSAGE)

        ext.run_in_background("Preparing request for %s..." % self.TOOL,
                              work, on_success, on_error)


class SendRepeaterAction(_SendAction):
    TOOL = "Repeater"

    def send(self, a):
        ext, p = self.ext, a.parsed
        caption = ext.current_tab_caption()
        print("[CurlCraft] Repeater: %s  tab='%s'" % (_target_label(p), caption))
        ext._callbacks.sendToRepeater(p.host, p.port, p.is_https,
                                      a.java_request, caption)
        ext.advance_tab_counter()


class SendIntruderAction(_SendAction):
    TOOL = "Intruder"

    def send(self, a):
        ext, p = self.ext, a.parsed
        print("[CurlCraft] Intruder: %s" % _target_label(p))
        ext._callbacks.sendToIntruder(p.host, p.port, p.is_https, a.java_request)


class ImportAction(ActionListener):
    """
    Load a cURL command from a .txt file into the input area.

    Restrictions enforced:
      - File chooser filter shows .txt files only
      - Hard reject if the file extension is not .txt (manual path entry)
      - Hard reject if the file exceeds MAX_FILE_BYTES (1 MB)
    The file itself is read in the background.
    """
    MAX_BYTES = MAX_FILE_BYTES

    def __init__(self, ext): self.ext = ext

    def actionPerformed(self, event):
        ext = self.ext
        fc = JFileChooser()
        fc.setDialogTitle("Import cURL Command (.txt, max 1 MB)")
        fc.setFileSelectionMode(JFileChooser.FILES_ONLY)
        fc.setAcceptAllFileFilterUsed(False)
        fc.addChoosableFileFilter(FileNameExtensionFilter("Text files (*.txt)", ["txt"]))

        if fc.showOpenDialog(ext._main_panel) != JFileChooser.APPROVE_OPTION:
            return
        self.import_file(fc.getSelectedFile().getAbsolutePath())

    def import_file(self, filepath):
        ext = self.ext

        if not filepath.lower().endswith(".txt"):
            JOptionPane.showMessageDialog(
                ext._main_panel,
                "Only .txt files are supported.\n\nSelected: " + filepath,
                "Invalid File Type", JOptionPane.WARNING_MESSAGE)
            ext.set_status("Import rejected: not a .txt file.", ok=False)
            return

        def work():
            size = os.path.getsize(filepath)
            if size > self.MAX_BYTES:
                return (None, size)
            with open(filepath, "rb") as fh:
                data = fh.read(self.MAX_BYTES + 1)
            return (data.decode("utf-8", "replace"), size)

        def on_success(result):
            content, size = result
            if content is None:
                size_kb = size / 1024.0
                JOptionPane.showMessageDialog(
                    ext._main_panel,
                    "File is too large to import.\n\n"
                    "  File size : %.1f KB\n"
                    "  Max allowed: 1024 KB (1 MB)\n\n"
                    "Please trim the file and try again." % size_kb,
                    "File Too Large", JOptionPane.WARNING_MESSAGE)
                ext.set_status("Import rejected: file is %.1f KB (limit is 1 MB)."
                               % size_kb, ok=False)
                return
            ext._curl_input.setText(content)
            ext._curl_input.setCaretPosition(0)
            ext.set_status("Loaded: %s  (%.1f KB)" % (filepath, size / 1024.0), ok=True)

        def on_error(err):
            JOptionPane.showMessageDialog(
                ext._main_panel, "Failed to read file:\n\n" + _error_text(err),
                "Import Error", JOptionPane.ERROR_MESSAGE)
            ext.set_status("Import error: " + _error_text(err), ok=False)

        ext.run_in_background("Reading %s..." % filepath, work, on_success, on_error)


class ClearAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, event):
        ext = self.ext
        ext._curl_input.setText("")
        ext._reset_outputs()
        ext.set_status_idle()


class ResetCounterAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, event):
        self.ext.reset_tab_counter()
        self.ext.set_status("Counter reset to 1.", ok=True)


# =============================================================================
# ParsedRequest
# =============================================================================
class ParsedRequest(object):
    def __init__(self):
        self.host           = ""
        self.port           = 80
        self.is_https       = False
        self.method         = "GET"
        self.path           = "/"
        self.headers        = []
        self.body           = ""    # byte str (UTF-8 for text, raw for files)
        self.is_multipart   = False
        self.form_fields    = []
        self.parse_warnings = []    # problems found while parsing (e.g. files)


# =============================================================================
# CurlParser
# =============================================================================
class CurlParser(object):

    _HEADER_FLAGS    = {"-H", "--header"}
    _DATA_FLAGS      = {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii"}
    _URLENCODE_FLAGS = {"--data-urlencode"}
    _JSON_FLAGS      = {"--json"}
    _FORM_FLAGS      = {"-F", "--form"}
    _METHOD_FLAGS    = {"-X", "--request"}
    _URL_FLAGS       = {"--url"}
    _USER_FLAGS      = {"-u", "--user"}
    _USERAGENT_FLAGS = {"-A", "--user-agent"}
    _COOKIE_FLAGS    = {"-b", "--cookie"}
    _IGNORE_FLAGS    = {"-k", "--insecure", "--compressed", "-L", "--location",
                        "-s", "--silent", "-v", "--verbose", "-i", "--include",
                        "-I", "--head", "-g", "--globoff", "-G", "--get",
                        "--http1.1", "--http2", "--no-keepalive"}
    _SKIP_VALUE_FLAGS = {"--resolve", "--connect-to", "--cacert", "--capath",
                         "--cert", "--key", "--output", "-o", "--max-time",
                         "--connect-timeout", "-m", "--retry", "--proxy", "-x",
                         "--interface", "--trace", "--trace-ascii"}

    def parse(self, raw_text):
        stripped = raw_text.strip()
        low = stripped.lower()
        if low.startswith("invoke-webrequest") or low.startswith("invoke-restmethod"):
            raise ValueError(
                "This looks like a PowerShell Invoke-WebRequest command, not cURL.\n"
                "Please use the browser's 'Copy as cURL' option instead."
            )
        normalised = self._normalise(raw_text)
        tokens     = self._tokenise(normalised)
        return self._extract(tokens)

    def _normalise(self, text):
        text = re.sub(r'\x1b\[[0-9;]*m', '', text)
        text = re.sub(r'\\\s*\n\s*', ' ', text)
        return text.strip()

    def _tokenise(self, line):
        tokens = []
        i = 0
        n = len(line)
        while i < n:
            if line[i].isspace():
                i += 1
                continue
            # $'ANSI-C quoting'
            if line[i] == '$' and i + 1 < n and line[i + 1] == "'":
                i += 2
                buf = []
                while i < n and line[i] != "'":
                    if line[i] == '\\' and i + 1 < n:
                        esc = line[i + 1]
                        i  += 2
                        m   = {'n':'\n','t':'\t','r':'\r','\\':'\\',
                               "'":"'",'\"':'"','a':'\a','b':'\b',
                               'f':'\f','v':'\v'}
                        buf.append(m.get(esc, esc))
                    else:
                        buf.append(line[i])
                        i += 1
                tokens.append("".join(buf))
                if i < n: i += 1
                continue
            # Single-quoted
            if line[i] == "'":
                i += 1
                start = i
                while i < n and line[i] != "'": i += 1
                tokens.append(line[start:i])
                if i < n: i += 1
                continue
            # Double-quoted
            if line[i] == '"':
                i += 1
                buf = []
                while i < n and line[i] != '"':
                    if line[i] == '\\' and i + 1 < n:
                        nxt = line[i + 1]
                        if nxt in ('"', '\\', '$', '`', '\n'):
                            buf.append(nxt)
                        else:
                            buf.append('\\')
                            buf.append(nxt)
                        i += 2
                    else:
                        buf.append(line[i])
                        i += 1
                tokens.append("".join(buf))
                if i < n: i += 1
                continue
            # Unquoted
            start = i
            while i < n and not line[i].isspace(): i += 1
            tokens.append(line[start:i])
        return tokens

    def _extract(self, tokens):
        req = ParsedRequest()
        if not tokens:
            raise ValueError("Empty token list - is this a valid cURL command?")

        first = tokens[0].lower()
        if not (first == "curl" or first.endswith("/curl")
                or first.endswith("\\curl") or "curl.exe" in first):
            raise ValueError(
                "Command must start with 'curl'. Got: '%s'" % tokens[0]
            )

        url_found    = False
        method_set   = False
        data_parts   = []
        json_body    = None
        header_names = set()

        i = 1
        while i < len(tokens):
            tok = tokens[i]

            if tok in self._IGNORE_FLAGS:
                i += 1; continue
            if tok in self._SKIP_VALUE_FLAGS:
                i += 2; continue
            if tok in self._URL_FLAGS:
                i += 1
                if i < len(tokens):
                    self._parse_url(tokens[i], req); url_found = True
                i += 1; continue
            if tok in self._METHOD_FLAGS:
                i += 1
                if i < len(tokens):
                    req.method = tokens[i].upper(); method_set = True
                i += 1; continue
            if re.match(r'^-X\S+$', tok):
                req.method = tok[2:].upper(); method_set = True
                i += 1; continue
            if tok in self._HEADER_FLAGS:
                i += 1
                if i < len(tokens):
                    self._add_header(tokens[i], req, header_names)
                i += 1; continue
            if tok in self._DATA_FLAGS:
                i += 1
                if i < len(tokens): data_parts.append(tokens[i])
                i += 1; continue
            if tok in self._URLENCODE_FLAGS:
                i += 1
                if i < len(tokens): data_parts.append(tokens[i])
                i += 1; continue
            if tok in self._JSON_FLAGS:
                i += 1
                if i < len(tokens):
                    json_body = tokens[i]
                    if "content-type" not in header_names:
                        req.headers.append(("Content-Type", "application/json"))
                        header_names.add("content-type")
                i += 1; continue
            if tok in self._FORM_FLAGS:
                i += 1
                if i < len(tokens):
                    req.is_multipart = True
                    req.form_fields.append(
                        self._parse_form_field(tokens[i], req.parse_warnings))
                i += 1; continue
            if tok in self._USERAGENT_FLAGS:
                i += 1
                if i < len(tokens) and "user-agent" not in header_names:
                    req.headers.append(("User-Agent", tokens[i]))
                    header_names.add("user-agent")
                i += 1; continue
            if tok in self._COOKIE_FLAGS:
                i += 1
                if i < len(tokens):
                    req.headers.append(("Cookie", tokens[i]))
                    header_names.add("cookie")
                i += 1; continue
            if tok in self._USER_FLAGS:
                i += 1
                if i < len(tokens) and "authorization" not in header_names:
                    enc = base64.b64encode(_to_bytes(tokens[i]))
                    req.headers.append(("Authorization", "Basic " + enc))
                    header_names.add("authorization")
                i += 1; continue
            if tok.startswith("-"):
                i += 1
                if i < len(tokens) and not tokens[i].startswith("-"):
                    if len(tok) == 2 or tok.startswith("--"):
                        i += 1
                continue
            if not url_found and ("://" in tok or tok.startswith("http")):
                self._parse_url(tok, req); url_found = True
                i += 1; continue
            i += 1

        if not url_found:
            raise ValueError(
                "No URL found. Ensure the command contains a valid "
                "http:// or https:// URL."
            )

        if json_body is not None:
            req.body = _to_bytes(json_body)
        elif data_parts:
            req.body = "&".join(_to_bytes(p) for p in data_parts)

        if req.is_multipart and req.form_fields:
            boundary = _random_boundary()
            req.body  = build_multipart_body(req.form_fields, boundary)
            ct_val    = "multipart/form-data; boundary=" + boundary
            req.headers = [(n, v) for n, v in req.headers
                           if n.lower() != "content-type"]
            req.headers.append(("Content-Type", ct_val))
            header_names.add("content-type")

        if req.body and not method_set:
            req.method = "POST"

        if "host" not in header_names:
            if (req.is_https and req.port == 443) or (not req.is_https and req.port == 80):
                host_val = req.host
            else:
                host_val = "%s:%d" % (req.host, req.port)
            req.headers.insert(0, ("Host", host_val))
            header_names.add("host")

        if req.body:
            for n, v in req.headers:
                if n.lower() == "content-length" and v.strip() != str(len(req.body)):
                    req.parse_warnings.append(
                        "Content-Length mismatch: the cURL command had %s, the "
                        "extracted body is %d bytes. Header corrected automatically."
                        % (v.strip(), len(req.body)))
            req.headers = [(n, v) for n, v in req.headers
                           if n.lower() != "content-length"]
            req.headers.append(("Content-Length", str(len(req.body))))

        return req

    def _parse_url(self, url_str, req):
        url_str = url_str.strip().strip("'").strip('"').strip()
        if not url_str.startswith("http"):
            url_str = "https://" + url_str
        p = urlparse(url_str)
        req.is_https = (p.scheme.lower() == "https")
        req.host     = (p.hostname or "").split(":")[0].strip()
        req.port     = int(p.port) if p.port else (443 if req.is_https else 80)
        path         = p.path if p.path else "/"
        req.path     = (path + "?" + p.query) if p.query else path

    def _add_header(self, hdr_str, req, seen):
        if ":" not in hdr_str:
            return
        idx   = hdr_str.index(":")
        name  = hdr_str[:idx].strip()
        value = hdr_str[idx + 1:].strip()
        req.headers.append((name, value))
        seen.add(name.lower())

    def _parse_form_field(self, field_str, warnings):
        field = {"name": "", "value": "", "filename": None, "content_type": None}
        if "=" not in field_str:
            field["name"] = field_str
            return field
        eq_idx        = field_str.index("=")
        field["name"] = field_str[:eq_idx]
        rest          = field_str[eq_idx + 1:]
        parts         = rest.split(";")
        value_part    = parts[0].strip()
        for attr in parts[1:]:
            attr = attr.strip()
            if attr.lower().startswith("type="):
                field["content_type"] = attr[5:].strip()
            elif attr.lower().startswith("filename="):
                field["filename"] = attr[9:].strip()
        if not value_part.startswith("@"):
            field["value"] = value_part
            return field

        filepath = os.path.expanduser(value_part[1:])
        field["filename"] = field["filename"] or os.path.basename(filepath)
        field["content_type"] = field["content_type"] or "application/octet-stream"
        if not os.path.isfile(filepath):
            warnings.append("Form field '%s': file not found (%s). "
                            "The part was sent with an empty body."
                            % (field["name"], filepath))
            return field
        try:
            size = os.path.getsize(filepath)
            if size > MAX_FILE_BYTES:
                warnings.append(
                    "Form field '%s': file %s is %.1f KB, over the 1 MB limit. "
                    "It was not read; the part was sent with an empty body."
                    % (field["name"], filepath, size / 1024.0))
                return field
            with open(filepath, "rb") as fh:
                field["value"] = fh.read(MAX_FILE_BYTES + 1)
        except (IOError, OSError) as e:
            warnings.append("Form field '%s': could not read %s (%s). "
                            "The part was sent with an empty body."
                            % (field["name"], filepath, e))
        return field


# =============================================================================
# Multipart body builder  -  returns a byte str
# =============================================================================
def _random_boundary():
    chars = string.ascii_letters + string.digits
    return "----CurlCraftBoundary" + "".join(random.choice(chars) for _ in range(20))


def build_multipart_body(form_fields, boundary):
    parts = []
    for f in form_fields:
        name, value, filename, ct = (
            f["name"], f["value"], f["filename"], f["content_type"]
        )
        hdr = u"--" + boundary + u"\r\n"
        if filename:
            hdr += (u'Content-Disposition: form-data; name="%s"; filename="%s"\r\n'
                    % (name, filename))
            hdr += u"Content-Type: %s\r\n" % (ct or "application/octet-stream")
        else:
            hdr += u'Content-Disposition: form-data; name="%s"\r\n' % name
        hdr += u"\r\n"
        # File contents are already raw bytes; text values are UTF-8 encoded.
        parts.append(_to_bytes(hdr) + _to_bytes(value))
    return "\r\n".join(parts) + "\r\n--" + _to_bytes(boundary) + "--\r\n"


# =============================================================================
# build_raw_http  -  returns the full request as a byte str
# =============================================================================
def build_raw_http(parsed):
    lines = [_to_bytes(u"%s %s HTTP/1.1" % (parsed.method, parsed.path))]
    has_connection = False
    for name, value in parsed.headers:
        lines.append(_to_bytes(name) + ": " + _to_bytes(value))
        if name.lower() == "connection":
            has_connection = True
    if not has_connection:
        lines.append("Connection: close")
    lines.append("")
    return "\r\n".join(lines) + "\r\n" + _to_bytes(parsed.body)


# =============================================================================
# build_summary  -  text for the Summary tab
# =============================================================================
def build_summary(parsed, warnings):
    ct = ""
    for name, val in parsed.headers:
        if name.lower() == "content-type":
            ct = val
            break
    lines = [
        u"=" * 52,
        u"  REQUEST SUMMARY",
        u"=" * 52,
        u"  Protocol    : %s" % ("HTTPS" if parsed.is_https else "HTTP"),
        u"  Host        : %s" % parsed.host,
        u"  Port        : %d" % parsed.port,
        u"  Method      : %s" % parsed.method,
        u"  Path        : %s" % parsed.path,
        u"  Content-Type: %s" % (ct if ct else "(none)"),
        u"  Body Size   : %d bytes" % len(parsed.body or ""),
        u"  Headers     : %d" % len(parsed.headers),
        u"",
    ]
    if warnings:
        lines += [u"-" * 52, u"  WARNINGS", u"-" * 52]
        for w in warnings:
            lines.append(u"  [!] " + _to_bytes(w).decode("utf-8", "replace"))
        lines.append(u"")
    else:
        lines.append(u"  [OK] No issues detected.")
    return u"\n".join(lines)


# =============================================================================
# validate_parsed  -  returns list of warning strings
# =============================================================================
def validate_parsed(parsed):
    warnings = list(parsed.parse_warnings)
    ct = ""
    for name, val in parsed.headers:
        if name.lower() == "content-type":
            ct = val.lower()

    if parsed.body and "application/json" in ct:
        try:
            json.loads(parsed.body)
        except ValueError as e:
            warnings.append(
                "Body is not valid JSON but Content-Type is application/json. "
                "(" + str(e) + ")"
            )

    if not parsed.host:
        warnings.append("Target host is empty.")
    if parsed.is_https and parsed.port == 80:
        warnings.append("HTTPS on port 80 - did you mean port 443?")
    if not parsed.is_https and parsed.port == 443:
        warnings.append("HTTP on port 443 - did you mean HTTPS?")
    return warnings
