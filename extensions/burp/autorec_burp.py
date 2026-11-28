# -*- coding: utf-8 -*-
"""
AutoRec for Burp Suite (Jython 2.7, legacy Extender API).

- Right-click any request(s) -> "Send to AutoRec (URL scan)".
- Optional passive capture: JS / JSON / source-map responses from hosts in
  Burp's target scope are collected; send them from the AutoRec tab.

Load: Extensions -> Installed -> Add -> Extension type: Python -> this file
(set the Jython standalone JAR under Extensions -> Settings first).
"""
import json
import re
import threading

from burp import IBurpExtender, IContextMenuFactory, IHttpListener, ITab
from java.awt import BorderLayout, FlowLayout
from java.util import ArrayList
from javax.swing import (BoxLayout, JButton, JCheckBox, JLabel, JMenuItem, JPanel, JPasswordField,
                         JTextField, SwingUtilities)

try:  # Jython 2.7
    import urllib2
except ImportError:  # pragma: no cover
    urllib2 = None

FILE_RE = re.compile(r"\.(?:js|mjs|map|json)(?:\?|$)", re.I)
MAX_CAPTURED = 1000


class BurpExtender(IBurpExtender, IContextMenuFactory, IHttpListener, ITab):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._captured = []
        self._lock = threading.Lock()
        callbacks.setExtensionName("AutoRec")
        self._build_ui()
        callbacks.registerContextMenuFactory(self)
        callbacks.registerHttpListener(self)
        callbacks.addSuiteTab(self)
        callbacks.printOutput("AutoRec loaded. API: " + self._api.getText())

    # ---------------- UI ----------------

    def _build_ui(self):
        self._panel = JPanel(BorderLayout())
        box = JPanel()
        box.setLayout(BoxLayout(box, BoxLayout.Y_AXIS))

        row = JPanel(FlowLayout(FlowLayout.LEFT))
        row.add(JLabel("AutoRec API:"))
        self._api = JTextField("http://127.0.0.1:8000", 30)
        row.add(self._api)
        row.add(JLabel("API token (if set):"))
        self._token = JPasswordField("", 20)
        row.add(self._token)
        box.add(row)

        row = JPanel(FlowLayout(FlowLayout.LEFT))
        self._passive = JCheckBox("Capture JS/JSON/source maps from in-scope hosts", False)
        row.add(self._passive)
        box.add(row)

        row = JPanel(FlowLayout(FlowLayout.LEFT))
        self._count = JLabel("0 files captured")
        row.add(self._count)
        row.add(JButton("Send captured to AutoRec", actionPerformed=lambda e: self._send_captured()))
        row.add(JButton("Clear", actionPerformed=lambda e: self._clear()))
        box.add(row)

        self._status = JLabel(" ")
        status_row = JPanel(FlowLayout(FlowLayout.LEFT))
        status_row.add(self._status)
        box.add(status_row)
        self._panel.add(box, BorderLayout.NORTH)

    def getTabCaption(self):
        return "AutoRec"

    def getUiComponent(self):
        return self._panel

    def _set_status(self, text):
        SwingUtilities.invokeLater(lambda: self._status.setText(text))

    def _update_count(self):
        n = len(self._captured)
        SwingUtilities.invokeLater(lambda: self._count.setText("%d file%s captured" % (n, "" if n == 1 else "s")))

    # ---------------- context menu ----------------

    def createMenuItems(self, invocation):
        messages = invocation.getSelectedMessages()
        if not messages:
            return None
        items = ArrayList()
        items.add(JMenuItem("Send to AutoRec (URL scan)",
                            actionPerformed=lambda e: self._send_async(self._urls(messages))))
        return items

    def _urls(self, messages):
        urls = []
        for m in messages:
            url = self._clean(self._helpers.analyzeRequest(m).getUrl())
            if url not in urls:
                urls.append(url)
        return urls

    @staticmethod
    def _clean(url):
        # Burp spells out default ports (https://x:443/); AutoRec scope rules match without them.
        return re.sub(r"^(https://[^/]+):443/|^(http://[^/]+):80/",
                      lambda m: (m.group(1) or m.group(2)) + "/", str(url), count=1)

    # ---------------- passive capture ----------------

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if messageIsRequest or not self._passive.isSelected():
            return
        url = self._helpers.analyzeRequest(messageInfo).getUrl()
        if not self._callbacks.isInScope(url):
            return
        text = self._clean(url)
        if not FILE_RE.search(text):
            response = messageInfo.getResponse()
            mime = self._helpers.analyzeResponse(response).getStatedMimeType() if response else ""
            if mime not in ("script", "JSON"):
                return
        with self._lock:
            if text not in self._captured and len(self._captured) < MAX_CAPTURED:
                self._captured.append(text)
        self._update_count()

    def _send_captured(self):
        with self._lock:
            urls = list(self._captured)
        if not urls:
            self._set_status("Nothing captured yet.")
            return
        self._send_async(urls[:MAX_CAPTURED], clear_on_success=True)

    def _clear(self):
        with self._lock:
            del self._captured[:]
        self._update_count()

    def _forget(self, sent):
        with self._lock:
            self._captured[:] = [u for u in self._captured if u not in set(sent)]
        self._update_count()

    # ---------------- API ----------------

    def _send_async(self, urls, clear_on_success=False):
        # Network off the Swing thread so Burp's UI never freezes.
        threading.Thread(target=self._send, args=(urls, clear_on_success)).start()

    def _send(self, urls, clear_on_success):
        base = self._api.getText().strip().rstrip("/")
        self._set_status("Sending %d URL(s)..." % len(urls))
        req = urllib2.Request(base + "/api/scans", json.dumps({"mode": "url", "urls": urls[:MAX_CAPTURED]}),
                              {"Content-Type": "application/json", "X-AutoRec-Client": "burp"})
        token = "".join(self._token.getPassword()).strip()
        if token:
            req.add_header("Authorization", "Bearer " + token)
        try:
            body = json.loads(urllib2.urlopen(req, timeout=30).read())
        except urllib2.HTTPError as e:
            try:
                detail = json.loads(e.read()).get("detail", "")
            except Exception:  # noqa: BLE001 - non-JSON error page
                detail = ""
            self._set_status("AutoRec refused (%d): %s" % (e.code, detail))
            self._callbacks.printError("AutoRec HTTP %d: %s" % (e.code, detail))
            return
        except Exception as e:  # noqa: BLE001 - connection refused, timeout, ...
            self._set_status("Can't reach AutoRec at %s. Is the backend running?" % base)
            self._callbacks.printError("AutoRec: %s" % e)
            return
        if clear_on_success:
            self._forget(urls)  # not _clear: more may have been captured while sending
        scans = ", ".join("#%s" % i for i in body.get("scans", [body.get("scan_id")]))
        self._set_status("Started AutoRec scan %s." % scans)
