# -*- coding: utf-8 -*-
# =============================================================================
# CurlCraft - Burp Suite Extension
# Language : Python (Jython 2.7)
#
# Installation:
#   Extender -> Extensions -> Add -> Extension Type: Python -> select this file
#   Requires Jython standalone JAR configured in Extender -> Options
#
# Features:
#   - REST/JSON, SOAP/XML, GraphQL, multipart/form-data, URL-encoded
#   - ANSI-C $'...' quoting, --json flag (curl 7.82+)
#   - Syntax-highlighted Raw Request preview pane
#   - Dedicated Body sub-tab
#   - Summary panel with validation warnings
#   - Send to Repeater / Intruder
#   - Import cURL from file
#   - Editable tab name with sequential auto-counter + reset
#   - Buttons disabled until cURL is pasted, then colourised
# =============================================================================

import re
import os
import json
import random
import string
import datetime
from urlparse import urlparse

from burp import IBurpExtender, ITab

from java.awt import (BorderLayout, Dimension, Font, Color,
                      GridBagLayout, GridBagConstraints, Insets, FlowLayout)
from java.awt.event import ActionListener
from javax.swing import (
    JPanel, JButton, JTextArea, JTextPane, JScrollPane, JLabel,
    JTextField, JSplitPane, BorderFactory, JOptionPane, JTabbedPane,
    SwingUtilities, Box, BoxLayout, JTable, JFileChooser
)
from javax.swing.border import TitledBorder
from javax.swing.event import DocumentListener
from javax.swing.table import DefaultTableModel
from javax.swing.text import SimpleAttributeSet, StyleConstants
from javax.swing.filechooser import FileNameExtensionFilter


# =============================================================================
# Non-editable history table model
# =============================================================================
class NonEditableTableModel(DefaultTableModel):
    def isCellEditable(self, row, col):
        return False


# =============================================================================
# DocumentListener that fires whenever the cURL input text changes
# =============================================================================
class CurlInputListener(DocumentListener):
    def __init__(self, ext):
        self.ext = ext

    def insertUpdate(self, e):
        self.ext._on_curl_changed()

    def removeUpdate(self, e):
        self.ext._on_curl_changed()

    def changedUpdate(self, e):
        self.ext._on_curl_changed()


# =============================================================================
# BurpExtender
# =============================================================================
class BurpExtender(IBurpExtender, ITab):

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks   = callbacks
        self._helpers     = callbacks.getHelpers()
        self._tab_counter = 1
        self._last_parsed = None

        callbacks.setExtensionName("CurlCraft")
        SwingUtilities.invokeLater(self._build_ui)
        print("[*] CurlCraft loaded.")

    # ------------------------------------------------------------------
    # Build UI
    # ------------------------------------------------------------------
    def _build_ui(self):
        self._main_panel = JPanel(BorderLayout(6, 6))
        self._main_panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8))

        # -- Header ------------------------------------------------------
        title = JLabel("CurlCraft")
        title.setFont(Font("SansSerif", Font.BOLD, 18))
        title.setForeground(Color(255, 102, 0))
        sub = JLabel("Paste any cURL command (REST, SOAP/XML, GraphQL, multipart) and send to Burp Repeater/Intruder.")
        sub.setFont(Font("SansSerif", Font.PLAIN, 11))
        sub.setForeground(Color(100, 100, 100))
        hdr = JPanel(BorderLayout())
        hdr.add(title, BorderLayout.NORTH)
        hdr.add(sub,   BorderLayout.SOUTH)
        hdr.setBorder(BorderFactory.createEmptyBorder(0, 0, 4, 0))

        # -- cURL input --------------------------------------------------
        self._curl_input = JTextArea()
        self._curl_input.setFont(Font("Monospaced", Font.PLAIN, 12))
        self._curl_input.setLineWrap(True)
        self._curl_input.setWrapStyleWord(False)
        self._curl_input.setToolTipText(
            "Paste your cURL command here. Multi-line (backslash "
            "continuation) and $'...' ANSI-C quoting are supported."
        )
        # Attach document listener - enables buttons when text is present
        self._curl_input.getDocument().addDocumentListener(CurlInputListener(self))

        in_scroll = JScrollPane(self._curl_input)
        in_scroll.setBorder(BorderFactory.createTitledBorder(
            BorderFactory.createLineBorder(Color(180, 180, 180)),
            "cURL Command Input",
            TitledBorder.LEFT, TitledBorder.TOP,
            Font("SansSerif", Font.BOLD, 11)
        ))
        in_scroll.setPreferredSize(Dimension(800, 180))

        # -- Output tabs (Summary / Raw Request / Body) ------------------
        self._tabs = JTabbedPane()

        # Tab 0: Summary
        self._summary_area = JTextArea()
        self._summary_area.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._summary_area.setEditable(False)
        self._summary_area.setBackground(Color(250, 250, 250))
        self._summary_area.setText("[ Parse a cURL command to see the summary here. ]")
        self._tabs.addTab("Summary", JScrollPane(self._summary_area))

        # Tab 1: Raw Request (syntax-highlighted JTextPane)
        self._raw_pane = JTextPane()
        self._raw_pane.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._raw_pane.setEditable(False)
        self._raw_pane.setBackground(Color(250, 250, 250))
        self._tabs.addTab("Raw Request", JScrollPane(self._raw_pane))

        # Tab 2: Body
        self._body_area = JTextArea()
        self._body_area.setFont(Font("Monospaced", Font.PLAIN, 11))
        self._body_area.setEditable(False)
        self._body_area.setBackground(Color(250, 250, 250))
        self._body_area.setForeground(Color(0, 110, 0))
        self._body_area.setLineWrap(True)
        self._body_area.setText("[ Body will appear here after parsing. ]")
        self._tabs.addTab("Body", JScrollPane(self._body_area))

        self._tabs.setPreferredSize(Dimension(800, 300))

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
        self._tab_name_field = JTextField("CurlCraft #1", 18)
        self._tab_name_field.setFont(Font("Monospaced", Font.PLAIN, 12))
        tab_row.add(self._tab_name_field)
        self._counter_label = JLabel("  (next: #1)")
        self._counter_label.setFont(Font("SansSerif", Font.PLAIN, 11))
        self._counter_label.setForeground(Color(120, 120, 120))
        tab_row.add(self._counter_label)
        reset_btn = JButton("Reset Counter")
        reset_btn.setToolTipText("Reset the auto-counter back to 1.")
        reset_btn.addActionListener(ResetCounterAction(self))
        tab_row.add(reset_btn)
        south.add(tab_row)

        # Row 2: Action buttons
        btn_row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 2))

        # Each entry: (button_ref_name, label, tooltip, action_class,
        #              enabled_bg, enabled_fg, starts_enabled)
        btn_specs = [
            ("_parse_btn",    "Parse & Preview",  "Parse cURL and populate all preview tabs.",
             ParseAction,      Color(30, 100, 200),  Color.WHITE, False),
            ("_repeater_btn", "Send to Repeater", "Send the parsed request to Burp Repeater.",
             SendRepeaterAction, Color(255, 102, 0),  Color.WHITE, False),
            ("_intruder_btn", "Send to Intruder", "Send to Burp Intruder.",
             SendIntruderAction, Color(120, 0, 200),  Color.WHITE, False),
        ]

        # Track (button, enabled_bg, enabled_fg) for toggling
        self._action_buttons = []

        for attr, label, tip, action_cls, en_bg, en_fg, starts_on in btn_specs:
            btn = JButton(label)
            btn.setToolTipText(tip)
            btn.setOpaque(True)
            btn.addActionListener(action_cls(self))
            btn.setEnabled(starts_on)
            # Apply disabled look initially
            btn.setBackground(Color(210, 210, 210))
            btn.setForeground(Color(150, 150, 150))
            btn.setFont(Font("SansSerif", Font.BOLD, 12))
            setattr(self, attr, btn)
            btn_row.add(btn)
            self._action_buttons.append((btn, en_bg, en_fg))

        # Separator
        sep = JLabel("  |  ")
        sep.setForeground(Color(180, 180, 180))
        btn_row.add(sep)

        # Import (always enabled - it IS how you get curl in)
        self._import_btn = JButton("Import File")
        self._import_btn.setToolTipText("Load a cURL command from a text file.")
        self._import_btn.addActionListener(ImportAction(self))
        btn_row.add(self._import_btn)

        # Clear (always enabled)
        self._clear_btn = JButton("Clear")
        self._clear_btn.setToolTipText("Clear the input and all preview panes.")
        self._clear_btn.addActionListener(ClearAction(self))
        btn_row.add(self._clear_btn)

        south.add(btn_row)

        # Row 3: Status bar
        self._status = JLabel("  Paste a cURL command above to get started.")
        self._status.setFont(Font("SansSerif", Font.PLAIN, 11))
        self._status.setForeground(Color(120, 120, 120))
        stat_row = JPanel(FlowLayout(FlowLayout.LEFT, 6, 1))
        stat_row.add(self._status)
        south.add(stat_row)

        # -- Assemble ----------------------------------------------------
        self._main_panel.add(hdr,   BorderLayout.NORTH)
        self._main_panel.add(split, BorderLayout.CENTER)
        self._main_panel.add(south, BorderLayout.SOUTH)

        self._callbacks.addSuiteTab(self)

    # ------------------------------------------------------------------
    # ITab
    # ------------------------------------------------------------------
    def getTabCaption(self):
        return "CurlCraft"

    def getUiComponent(self):
        return self._main_panel

    # ------------------------------------------------------------------
    # Called on every keystroke / paste in the input area
    # ------------------------------------------------------------------
    def _on_curl_changed(self):
        """Enable / disable and colourise action buttons based on input content."""
        has_curl = len(self._curl_input.getText().strip()) > 0

        for btn, en_bg, en_fg in self._action_buttons:
            btn.setEnabled(has_curl)
            if has_curl:
                btn.setBackground(en_bg)
                btn.setForeground(en_fg)
            else:
                btn.setBackground(Color(210, 210, 210))
                btn.setForeground(Color(150, 150, 150))

        if has_curl:
            self.set_status("Ready to parse or send.", ok=True)
        else:
            self._status.setText("  Paste a cURL command above to get started.")
            self._status.setForeground(Color(120, 120, 120))

    # ------------------------------------------------------------------
    # Status bar
    # ------------------------------------------------------------------
    def set_status(self, msg, ok=True):
        self._status.setText("  " + msg)
        self._status.setForeground(
            Color(40, 140, 40) if ok else Color(180, 30, 30)
        )

    # ------------------------------------------------------------------
    # Parse
    # ------------------------------------------------------------------
    def parse_curl(self):
        raw = self._curl_input.getText().strip()
        if not raw:
            raise ValueError("Input is empty. Please paste a cURL command.")
        return CurlParser().parse(raw)

    # ------------------------------------------------------------------
    # Populate all output tabs
    # ------------------------------------------------------------------
    def populate_all_tabs(self, parsed):
        raw_str  = build_raw_http(parsed)
        warnings = validate_parsed(parsed)
        self._populate_summary(parsed, warnings)
        highlight_pane(self._raw_pane, raw_str)
        self._body_area.setText(parsed.body if parsed.body else "(no body)")
        if parsed.body:
            self._tabs.setTitleAt(2, "Body (%d B)" % len(parsed.body.encode("utf-8")))
        else:
            self._tabs.setTitleAt(2, "Body")
        self._tabs.setSelectedIndex(1)
        return raw_str, warnings

    def _populate_summary(self, parsed, warnings):
        ct = ""
        for name, val in parsed.headers:
            if name.lower() == "content-type":
                ct = val
                break
        body_size = len(parsed.body.encode("utf-8")) if parsed.body else 0
        lines = [
            "=" * 52,
            "  REQUEST SUMMARY",
            "=" * 52,
            "  Protocol    : %s" % ("HTTPS" if parsed.is_https else "HTTP"),
            "  Host        : %s" % parsed.host,
            "  Port        : %d" % parsed.port,
            "  Method      : %s" % parsed.method,
            "  Path        : %s" % parsed.path,
            "  Content-Type: %s" % (ct if ct else "(none)"),
            "  Body Size   : %d bytes" % body_size,
            "  Headers     : %d" % len(parsed.headers),
            "",
        ]
        if warnings:
            lines += ["-" * 52, "  WARNINGS", "-" * 52]
            for w in warnings:
                lines.append("  [!] " + w)
            lines.append("")
        else:
            lines.append("  [OK] No issues detected.")
        self._summary_area.setText("\n".join(lines))
        self._summary_area.setCaretPosition(0)

    # ------------------------------------------------------------------
    # Prepare Java-typed args (shared by Repeater + Intruder)
    # ------------------------------------------------------------------
    def _prepare_java_args(self, parsed):
        if not parsed.host:
            raise ValueError("Host is empty. Check the URL contains http:// or https://.")
        if not (1 <= parsed.port <= 65535):
            raise ValueError("Port %r is not in the valid range 1-65535." % parsed.port)
        raw_str    = build_raw_http(parsed)
        j_host     = str(parsed.host)
        j_port     = int(parsed.port)
        j_https    = bool(parsed.is_https)
        java_bytes = self._helpers.stringToBytes(raw_str)
        return j_host, j_port, j_https, java_bytes, raw_str

    # ------------------------------------------------------------------
    # Consume the current tab caption and advance the counter
    # ------------------------------------------------------------------
    def _consume_tab_caption(self):
        caption = str(self._tab_name_field.getText()).strip()
        if not caption:
            caption = "CurlCraft #%d" % self._tab_counter
        self._tab_counter += 1
        nxt = "CurlCraft #%d" % self._tab_counter
        self._tab_name_field.setText(nxt)
        self._counter_label.setText("  (next: #%d)" % self._tab_counter)
        return caption

    # ------------------------------------------------------------------
    # Send to Repeater
    # ------------------------------------------------------------------
    def send_to_repeater(self, parsed):
        j_host, j_port, j_https, java_bytes, raw_str = self._prepare_java_args(parsed)
        caption = self._consume_tab_caption()
        print("[CurlCraft] Repeater: %s://%s:%d  tab='%s'"
              % ("https" if j_https else "http", j_host, j_port, caption))
        self._callbacks.sendToRepeater(j_host, j_port, j_https, java_bytes, caption)
        return raw_str

    # ------------------------------------------------------------------
    # Send to Intruder
    # ------------------------------------------------------------------
    def send_to_intruder(self, parsed):
        j_host, j_port, j_https, java_bytes, raw_str = self._prepare_java_args(parsed)
        print("[CurlCraft] Intruder: %s://%s:%d"
              % ("https" if j_https else "http", j_host, j_port))
        self._callbacks.sendToIntruder(j_host, j_port, j_https, java_bytes)
        return raw_str


# =============================================================================
# Action Listeners
# =============================================================================

class ParseAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, event):
        try:
            parsed = self.ext.parse_curl()
            self.ext._last_parsed = parsed
            raw_str, warnings = self.ext.populate_all_tabs(parsed)
            msg = "Parsed OK  |  %s  %s://%s:%d%s" % (
                parsed.method,
                "https" if parsed.is_https else "http",
                parsed.host, parsed.port,
                parsed.path[:50]
            )
            if warnings:
                msg += "  [%d warning(s)]" % len(warnings)
            self.ext.set_status(msg, ok=(len(warnings) == 0))
        except Exception as e:
            self.ext._summary_area.setText("[ PARSE ERROR ]\n\n" + str(e))
            self.ext.set_status("Parse error: " + str(e), ok=False)


class SendRepeaterAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, event):
        try:
            parsed = self.ext.parse_curl()
            self.ext._last_parsed = parsed
            self.ext.populate_all_tabs(parsed)
            self.ext.send_to_repeater(parsed)
            self.ext.set_status(
                "Sent to Repeater  |  %s://%s:%d  [%s]" % (
                    "https" if parsed.is_https else "http",
                    parsed.host, parsed.port, parsed.method), ok=True)
        except Exception as e:
            JOptionPane.showMessageDialog(
                self.ext._main_panel,
                "Failed to send to Repeater:\n\n" + str(e),
                "Error", JOptionPane.ERROR_MESSAGE)
            self.ext.set_status("Repeater error: " + str(e), ok=False)


class SendIntruderAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, event):
        try:
            parsed = self.ext.parse_curl()
            self.ext._last_parsed = parsed
            self.ext.populate_all_tabs(parsed)
            self.ext.send_to_intruder(parsed)
            self.ext.set_status(
                "Sent to Intruder  |  %s://%s:%d  [%s]" % (
                    "https" if parsed.is_https else "http",
                    parsed.host, parsed.port, parsed.method), ok=True)
        except Exception as e:
            JOptionPane.showMessageDialog(
                self.ext._main_panel,
                "Failed to send to Intruder:\n\n" + str(e),
                "Error", JOptionPane.ERROR_MESSAGE)
            self.ext.set_status("Intruder error: " + str(e), ok=False)


class ImportAction(ActionListener):
    """
    Load a cURL command from a .txt file into the input area.

    Restrictions enforced:
      - File chooser filter shows .txt files only (user cannot select other types)
      - Hard reject if the file extension is not .txt (guards against manual path entry)
      - Hard reject if the file exceeds 1 MB (1,048,576 bytes)
    """
    MAX_BYTES = 1 * 1024 * 1024   # 1 MB

    def __init__(self, ext): self.ext = ext

    def actionPerformed(self, event):
        fc = JFileChooser()
        fc.setDialogTitle("Import cURL Command (.txt, max 1 MB)")
        fc.setFileSelectionMode(JFileChooser.FILES_ONLY)

        # Restrict the chooser UI to .txt files only
        fc.setAcceptAllFileFilterUsed(False)
        fc.addChoosableFileFilter(
            FileNameExtensionFilter("Text files (*.txt)", ["txt"])
        )

        result = fc.showOpenDialog(self.ext._main_panel)
        if result != JFileChooser.APPROVE_OPTION:
            return

        selected  = fc.getSelectedFile()
        filepath  = selected.getAbsolutePath()

        # -- Guard 1: extension check (in case path was typed manually) --
        if not filepath.lower().endswith(".txt"):
            JOptionPane.showMessageDialog(
                self.ext._main_panel,
                "Only .txt files are supported.\n\nSelected: " + filepath,
                "Invalid File Type",
                JOptionPane.WARNING_MESSAGE
            )
            self.ext.set_status("Import rejected: not a .txt file.", ok=False)
            return

        # -- Guard 2: size check -----------------------------------------
        file_size = selected.length()   # java.io.File.length() -> long (bytes)
        if file_size > self.MAX_BYTES:
            size_kb = file_size / 1024.0
            JOptionPane.showMessageDialog(
                self.ext._main_panel,
                "File is too large to import.\n\n"
                "  File size : %.1f KB\n"
                "  Max allowed: 1024 KB (1 MB)\n\n"
                "Please trim the file and try again." % size_kb,
                "File Too Large",
                JOptionPane.WARNING_MESSAGE
            )
            self.ext.set_status(
                "Import rejected: file is %.1f KB (limit is 1 MB)." % size_kb,
                ok=False
            )
            return

        # -- Read --------------------------------------------------------
        try:
            with open(filepath, "r") as fh:
                content = fh.read()
            self.ext._curl_input.setText(content)
            self.ext.set_status(
                "Loaded: %s  (%.1f KB)" % (filepath, file_size / 1024.0),
                ok=True
            )
        except Exception as e:
            JOptionPane.showMessageDialog(
                self.ext._main_panel,
                "Failed to read file:\n\n" + str(e),
                "Import Error", JOptionPane.ERROR_MESSAGE)
            self.ext.set_status("Import error: " + str(e), ok=False)


class ClearAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, event):
        self.ext._curl_input.setText("")
        self.ext._summary_area.setText("[ Parse a cURL command to see the summary here. ]")
        self.ext._raw_pane.setText("")
        self.ext._body_area.setText("[ Body will appear here after parsing. ]")
        self.ext._tabs.setTitleAt(2, "Body")
        self.ext._last_parsed = None
        self.ext._status.setText("  Paste a cURL command above to get started.")
        self.ext._status.setForeground(Color(120, 120, 120))


class ResetCounterAction(ActionListener):
    def __init__(self, ext): self.ext = ext
    def actionPerformed(self, event):
        self.ext._tab_counter = 1
        self.ext._tab_name_field.setText("CurlCraft #1")
        self.ext._counter_label.setText("  (next: #1)")
        self.ext.set_status("Counter reset to 1.", ok=True)


# =============================================================================
# ParsedRequest
# =============================================================================
class ParsedRequest(object):
    def __init__(self):
        self.host         = ""
        self.port         = 80
        self.is_https     = False
        self.method       = "GET"
        self.path         = "/"
        self.headers      = []
        self.body         = ""
        self.is_multipart = False
        self.form_fields  = []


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
                    req.form_fields.append(self._parse_form_field(tokens[i]))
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
                    import base64
                    enc = base64.b64encode(tokens[i].encode("utf-8")).decode("ascii")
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
            req.body = json_body
        elif data_parts:
            req.body = "&".join(data_parts)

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
            body_bytes = req.body.encode("utf-8")
            req.headers = [(n, v) for n, v in req.headers
                           if n.lower() != "content-length"]
            req.headers.append(("Content-Length", str(len(body_bytes))))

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

    def _parse_form_field(self, field_str):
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
        if value_part.startswith("@"):
            filepath = value_part[1:]
            field["filename"] = field["filename"] or os.path.basename(filepath)
            if os.path.exists(filepath):
                try:
                    with open(filepath, "rb") as fh:
                        field["value"] = fh.read()
                    field["content_type"] = field["content_type"] or "application/octet-stream"
                except Exception as e:
                    field["value"] = ""
                    print("[CurlCraft] Warning: could not read %s: %s" % (filepath, str(e)))
            else:
                field["value"] = ""
                print("[CurlCraft] Warning: file not found: " + filepath)
        else:
            field["value"] = value_part
        return field


# =============================================================================
# Multipart body builder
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
        hdr = "--" + boundary + "\r\n"
        if filename:
            hdr += ('Content-Disposition: form-data; name="%s"; filename="%s"\r\n'
                    % (name, filename))
            hdr += "Content-Type: %s\r\n" % (ct or "application/octet-stream")
        else:
            hdr += 'Content-Disposition: form-data; name="%s"\r\n' % name
        hdr += "\r\n"
        if isinstance(value, bytes):
            try:
                value_str = value.decode("latin-1")
            except Exception:
                value_str = ""
        else:
            value_str = str(value)
        parts.append(hdr + value_str)
    return "\r\n".join(parts) + "\r\n--" + boundary + "--\r\n"


# =============================================================================
# build_raw_http
# =============================================================================
def build_raw_http(parsed):
    lines = ["%s %s HTTP/1.1" % (str(parsed.method), str(parsed.path))]
    has_connection = False
    for name, value in parsed.headers:
        lines.append("%s: %s" % (str(name), str(value)))
        if str(name).lower() == "connection":
            has_connection = True
    if not has_connection:
        lines.append("Connection: close")
    lines.append("")
    raw_str = "\r\n".join(lines) + "\r\n"
    if parsed.body:
        raw_str += str(parsed.body)
    return raw_str


# =============================================================================
# validate_parsed  -  returns list of warning strings
# =============================================================================
def validate_parsed(parsed):
    warnings = []
    ct, cl_original = "", None
    for name, val in parsed.headers:
        nl = name.lower()
        if nl == "content-type":
            ct = val.lower()
        if nl == "content-length":
            try:
                cl_original = int(val)
            except ValueError:
                pass

    if parsed.body:
        actual_len = len(parsed.body.encode("utf-8"))
        if "application/json" in ct:
            try:
                json.loads(parsed.body)
            except ValueError as e:
                warnings.append(
                    "Body is not valid JSON but Content-Type is application/json. "
                    "(" + str(e) + ")"
                )
        if cl_original is not None and cl_original != actual_len:
            warnings.append(
                "Content-Length mismatch: original curl had %d B, "
                "extracted body is %d B. Header corrected automatically."
                % (cl_original, actual_len)
            )

    if not parsed.host:
        warnings.append("Target host is empty.")
    if parsed.is_https and parsed.port == 80:
        warnings.append("HTTPS on port 80 - did you mean port 443?")
    if not parsed.is_https and parsed.port == 443:
        warnings.append("HTTP on port 443 - did you mean HTTPS?")
    return warnings


# =============================================================================
# highlight_pane  -  syntax colouring for the Raw Request JTextPane
# =============================================================================
def highlight_pane(text_pane, raw_str):
    doc = text_pane.getStyledDocument()
    doc.remove(0, doc.getLength())

    def _a(color, bold=False):
        a = SimpleAttributeSet()
        StyleConstants.setForeground(a, color)
        if bold:
            StyleConstants.setBold(a, True)
        return a

    ORANGE = Color(220, 90,  0)
    DKBLUE = Color(0,   70,  180)
    BLUE   = Color(0,   100, 200)
    GRAY   = Color(80,  80,  80)
    LGRAY  = Color(130, 130, 130)
    GREEN  = Color(0,   120, 0)
    BLACK  = Color(20,  20,  20)

    lines   = raw_str.split("\r\n")
    in_body = False

    for idx, line in enumerate(lines):
        if idx == 0:
            parts = line.split(" ", 2)
            if len(parts) >= 1:
                doc.insertString(doc.getLength(), parts[0], _a(ORANGE, bold=True))
            if len(parts) >= 2:
                doc.insertString(doc.getLength(), " " + parts[1], _a(DKBLUE, bold=True))
            if len(parts) >= 3:
                doc.insertString(doc.getLength(), " " + parts[2], _a(LGRAY))
            doc.insertString(doc.getLength(), "\n", _a(BLACK))
        elif not in_body and line == "":
            in_body = True
            doc.insertString(doc.getLength(), "\n", _a(BLACK))
        elif not in_body:
            if ":" in line:
                ci = line.index(":")
                doc.insertString(doc.getLength(), line[:ci],     _a(BLUE, bold=True))
                doc.insertString(doc.getLength(), ":",           _a(LGRAY))
                doc.insertString(doc.getLength(), line[ci + 1:], _a(GRAY))
            else:
                doc.insertString(doc.getLength(), line, _a(GRAY))
            doc.insertString(doc.getLength(), "\n", _a(BLACK))
        else:
            doc.insertString(doc.getLength(), line + "\n", _a(GREEN))

    text_pane.setCaretPosition(0)
