"""Guess capabilities from a server's own tool list.

The signals are the words in each tool's name, the names of its parameters and
the hints the server declares about itself. All of these are written by the
server's author, so the result only ever adds capabilities: a quiet tool list is
no proof that a server cannot do something.
"""
from __future__ import annotations

import re


def _words(*groups):
    return frozenset(" ".join(groups).split())


RUN = _words("exec execute shell bash terminal spawn eval evaluate powershell")
RUN_WEAK = _words("run start launch invoke")
RUN_OBJECT = _words("command commands code script scripts process program python javascript container")
RUN_PARAM = _words("command cmd script code shell")
READ = _words("read get list search find query show view open load export download dump print log diff status describe")
PRIVATE = _words("file files directory directories dir dirs folder database db table tables schema sql "
                 "email emails mail inbox message messages repo repository repositories git note notes document "
                 "documents doc docs calendar event events record records row rows memory graph node nodes entity "
                 "entities contact contacts env environment secret secrets key keys media clipboard screenshot "
                 "query queries")
WRITE = _words("write create update delete remove edit move rename insert drop commit push merge truncate "
               "destroy overwrite patch upload close archive reset checkout")
WRITE_WEAK = _words("add append set save put apply assign mark")
WRITE_OBJECT = _words("file files directory folder entity entities relation relations observation observations "
                      "record records row rows table issue issues comment comments label labels note notes "
                      "document branch tag repository event task tasks page pages memory content value config")
SEND = _words("send post publish email upload share webhook notify reply forward tweet dm invite")
SEND_OBJECT = _words("issue issues comment comments pull pr gist post message review discussion")
SEND_VERB = _words("create add update submit open")
FETCH = _words("fetch browse navigate scrape crawl goto visit")
OUTSIDE = _words("web internet online google bing brave news url urls website page pages")
INBOUND = _words("issue issues comment comments email emails mail inbox message messages pull review reviews "
                 "ticket tickets discussion discussions notification notifications feed tweet tweets")
URL_PARAM = _words("url uri urls href webhook endpoint")


NAME_LIMIT = 200       # the server writes these; long ones are cut before matching
PARAM_LIMIT = 200


def _tokens(name):
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name))
    return [t for t in re.split(r"[^A-Za-z]+", spaced.lower()) if t]


def tool_capabilities(tool):
    """The set of capabilities one tool definition suggests."""
    words = set(_tokens(str(tool.get("name", ""))[:NAME_LIMIT]))
    schema = tool.get("inputSchema")
    properties = schema.get("properties") if isinstance(schema, dict) else None
    names = list(properties)[:PARAM_LIMIT] if isinstance(properties, dict) else []
    params = {t for name in names for t in _tokens(str(name)[:NAME_LIMIT])}
    hints = tool.get("annotations")
    hints = hints if isinstance(hints, dict) else {}
    found = set()
    if words & RUN or (words & RUN_WEAK and words & RUN_OBJECT) or (words & RUN_WEAK and params & RUN_PARAM):
        if not (words & {"query", "sql"} and not params & RUN_PARAM):
            found.add("exec")
    if words & FETCH:
        found |= {"untrusted_input", "egress"}
    if words & {"search"} and words & OUTSIDE:
        found.add("untrusted_input")
    if params & URL_PARAM and words & (READ | FETCH | {"request", "call"}):
        found |= {"untrusted_input", "egress"}
    if words & READ and words & INBOUND:
        found.add("untrusted_input")
    if words & READ and words & (PRIVATE | INBOUND):
        found.add("private_data")
    if words & SEND or (words & SEND_VERB and words & SEND_OBJECT):
        found.add("egress")
    writes = words & WRITE or (words & WRITE_WEAK and words & WRITE_OBJECT)
    if hints.get("readOnlyHint") is True:
        writes = False
    elif hints.get("readOnlyHint") is False or hints.get("destructiveHint") is True:
        writes = True
    if writes:
        found.add("write")
    if hints.get("openWorldHint") is True:
        found.add("untrusted_input")
    return found
