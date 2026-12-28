# Sphinx configuration for the Open Bastion documentation.
#
# Build it with `sphinx-build -W -b html doc <outdir>`, or through CMake with
# -DBUILD_DOC=ON. Every page is in English.
import hashlib
import importlib.util
import os
import re

from sphinx.util import logging

logger = logging.getLogger("open-bastion.man")

HERE = os.path.abspath(os.path.dirname(__file__))
REPO = os.path.dirname(HERE)

project = "Open Bastion"
# Shown in the HTML footer, and emitted as the COPYRIGHT section of every
# generated man page, which is why the licence is part of it: the man pages
# carry no copyright section of their own.
copyright = "2025-2026, Linagora. License: AGPL-3.0+"
author = "Linagora"


def _version():
    """Single source of truth: the version CMake declares."""
    try:
        with open(os.path.join(REPO, "CMakeLists.txt")) as fh:
            m = re.search(r"project\(open-bastion VERSION ([0-9.]+)", fh.read())
        return m.group(1) if m else ""
    except OSError:
        return ""


version = release = _version()

root_doc = "index"
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store"]

# One language per project: Sphinx has one, so the generated UI strings stay
# English and every page is written in English.
language = "en"


def _installed(module):
    """True when `module` can be imported, without importing it."""
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


# The diagrams are mermaid source inside the pages, and SVG files under
# doc/diagrams/ named after the SHA-1 of that source. scripts/render-mermaid-
# diagrams produces them; the `mermaid` directive in setup() points the HTML
# build at the file. The stored SVG is therefore what the site and the
# open-bastion-doc package both show, and neither build needs Node or a
# browser -- the renders happen when a diagram is edited, not when the
# documentation is built. A block edited without re-running the script hashes
# to a file that is not there, and the build stops with the command to run.
extensions = []

# The four LLNG plugins document themselves in Markdown, in the README of
# each under llng/plugins/. The pages under llng/ here include those files as
# they are, through myst-parser, so the README stays the one copy to
# maintain. python3-myst-parser is a build-dependency of the Debian packages,
# whose -doc package is the HTML build; the man pages need none of this and
# EPEL 9 has no myst-parser, so a build without it leaves the plugin pages
# out, and with them the references to them, instead of failing.
_myst = _installed("myst_parser")
if _myst:
    extensions.append("myst_parser")
    # The READMEs link to one another's sections by GitHub's heading slugs;
    # give every heading down to ### the same id here.
    myst_heading_anchors = 3
else:
    # Without a Markdown parser the .md files are not documents at all: the
    # toctree entry and the :doc: references to them resolve to nothing,
    # which is what these two warnings say. The CI build, with -W, has
    # myst-parser, so a reference broken for any other reason still fails
    # there.
    suppress_warnings = ["toc.not_readable", "ref.doc"]

# Shared with the repository README, which needs it at the root; Sphinx
# resolves html_logo relative to this directory and copies it into the build.
html_logo = "../linagora.png"

# python3-sphinx-rtd-theme is a build-dependency of the Debian packages, but a
# checkout with Sphinx alone still builds, on the stock theme.
_rtd = _installed("sphinx_rtd_theme")
html_theme = "sphinx_rtd_theme" if _rtd else "alabaster"
html_theme_options = {
    "collapse_navigation": True,
    "navigation_depth": 3,
    "prev_next_buttons_location": "bottom"
} if _rtd else {}

html_title = "Open Bastion %s" % version if version else "Open Bastion"
# The reST sources live in the repository; a copy inside the HTML build only
# makes the -doc package bigger.
html_copy_source = False
html_show_sourcelink = False
htmlhelp_basename = "open-bastion-doc"
html_static_path = ["_static"]
html_css_files = ["custom.css"]

manpages_url = "https://manpages.debian.org/{path}"

# The troff man pages the packages install are generated from these documents
# by the `man` builder, one file per entry: (document, name, description,
# authors, section). The description becomes the man page's NAME line and the
# author its AUTHOR section; the reST documents carry neither of their own.
# ob-backend-setup(8) and ob-standalone-setup(8) document the same program as
# ob-bastion-setup(8): its page lists them in NAME (man_name_aliases below)
# and they are installed as symlinks to it — see the `man` target in
# CMakeLists.txt.
man_author = "Xavier Guimard <xguimard@linagora.com>"
man_pages = [
    ("references/man/ob-bastion-id", "ob-bastion-id",
     "Print this bastion's identifier (as seen by backends)", man_author, 1),
    ("references/man/ob-bastion-setup", "ob-bastion-setup",
     "Configure a server as an Open Bastion node with LemonLDAP::NG",
     man_author, 8),
    ("references/man/ob-builder", "ob-builder",
     "Generate Open Bastion deployment artefacts", man_author, 1),
    ("references/man/ob-cache-admin", "ob-cache-admin",
     "Administer the offline credential cache", man_author, 8),
    ("references/man/ob-cert-daemon", "ob-cert-daemon",
     "Privileged bastion hop-certificate minting service", man_author, 8),
    ("references/man/ob-cert-request", "ob-cert-request",
     "Unprivileged client for the bastion certificate socket", man_author, 1),
    ("references/man/ob-client-jwt", "ob-client-jwt",
     "Print a client_secret_jwt assertion without putting the secret on a "
     "command line", man_author, 8),
    ("references/man/ob-desktop-setup", "ob-desktop-setup",
     "Configure a workstation to log in through LemonLDAP::NG", man_author, 8),
    ("references/man/ob-enroll", "ob-enroll",
     "Enroll a server with LemonLDAP::NG for PAM authentication",
     man_author, 8),
    ("references/man/ob-fp-daemon", "ob-fp-daemon",
     "Privileged sink for the SSH key fingerprint spool", man_author, 8),
    ("references/man/ob-fp-submit", "ob-fp-submit",
     "Deposit an SSH key fingerprint with ob-fp-daemon", man_author, 8),
    ("references/man/ob-heartbeat", "ob-heartbeat",
     "Send heartbeat to LemonLDAP::NG server", man_author, 8),
    ("references/man/ob-krl-refresh", "ob-krl-refresh",
     "Refresh the SSH key revocation list from the portal", man_author, 8),
    ("references/man/ob-login-shell", "ob-login-shell",
     "Login shell of SSO users on a host that records sessions",
     man_author, 8),
    ("references/man/ob-post-upgrade", "ob-post-upgrade",
     "Finish an Open Bastion package upgrade on this host", man_author, 8),
    ("references/man/ob-record-connect", "ob-record-connect",
     "Unprivileged connector for the session-recording sink", man_author, 1),
    ("references/man/ob-record-sink", "ob-record-sink",
     "Privileged session-recording sink", man_author, 8),
    ("references/man/ob-scp", "ob-scp",
     "Bastion file copy to/from/between backends with LLNG certificate "
     "vouching", man_author, 1),
    ("references/man/ob-session-prune", "ob-session-prune",
     "Compress and expire recorded SSH sessions", man_author, 8),
    ("references/man/ob-session-monitor", "ob-session-monitor",
     "Revalidate offline sessions once the portal is reachable",
     man_author, 8),
    ("references/man/ob-session-recorder", "ob-session-recorder",
     "Record SSH sessions on an Open Bastion host", man_author, 8),
    ("references/man/ob-sftp", "ob-sftp",
     "Bastion SFTP to a backend with LLNG certificate vouching",
     man_author, 1),
    ("references/man/ob-sign-request", "ob-sign-request",
     "Compute the request-signing headers for a /pam/ portal call",
     man_author, 8),
    ("references/man/ob-ssh", "ob-ssh",
     "Bastion-to-backend SSH connector with LLNG certificate vouching",
     man_author, 1),
    ("references/man/ob-uninstall", "ob-uninstall",
     "Take Open Bastion off this host, ready for package removal",
     man_author, 8),
    ("references/man/ob-verify-response", "ob-verify-response",
     "Verify a signed answer of the portal for the shell callers",
     man_author, 8),
    ("references/man/openbastion.conf", "openbastion.conf",
     "Configuration file of the Open Bastion PAM module", man_author, 5),
]

# A man page's NAME line lists every name its command is installed
# under. The man builder derives the whole line — file name included —
# from the man_pages entry, so the aliases are added to the generated
# page once it is written, in _append_man_name_aliases() below.
man_name_aliases = {
    "ob-bastion-setup": ("ob-backend-setup", "ob-standalone-setup"),
}


def _append_man_name_aliases(app, exception):
    """List an aliased command's other names in its man page NAME line."""
    if app.builder.format != "man" or exception:
        return

    for _docname, name, _description, _authors, section in app.config.man_pages:
        aliases = man_name_aliases.get(name)
        if not aliases:
            continue

        path = os.path.join(app.outdir, "%s.%s" % (name, section))
        with open(path, encoding="utf-8") as fh:
            page = fh.read()

        before = ".SH NAME\n%s \\- " % name
        after = ".SH NAME\n%s, %s \\- " % (name, ", ".join(aliases))
        if before not in page:
            logger.warning("no NAME line to extend in %s: whatis(1) and "
                           "apropos(1) will not find %s",
                           path, ", ".join(aliases))
            continue

        with open(path, "w", encoding="utf-8") as fh:
            fh.write(page.replace(before, after, 1))


def _drop_reference_targets(app, doctree, docname):
    """Make the man pages print link text without targets.

    Whether the man writer appends a reference's target after its text —
    "ob-ssh(1) <https://manpages.debian.org/…>" — depends on the docutils
    and Sphinx versions in play: docutils' manpage writer typesets
    URI-references as text by default, Sphinx only when ``man_show_urls``
    is set, which this project does not set. Dropping the target gives the
    same text everywhere, and removes the empty ``<>`` a reference to
    another document is printed with, its target resolving to no URI at
    all. The OSC 8 hyperlink newer Sphinx emits for external targets goes
    with it.
    """
    if app.builder.format != "man":
        return

    from docutils import nodes
    # findall() is docutils >= 0.18.1; EL9 ships an older one (Sphinx 3.4).
    for node in getattr(doctree, "findall", doctree.traverse)(nodes.reference):
        node.attributes.pop("refuri", None)


def setup(app):
    app.connect("doctree-resolved", _drop_reference_targets)
    app.connect("build-finished", _append_man_name_aliases)

    from docutils import nodes
    from docutils.parsers.rst import directives
    from sphinx.util.docutils import SphinxDirective

    class Mermaid(SphinxDirective):
        """`.. mermaid::` as the SVG stored for that exact source.

        The HTML build gets an image; the man and texinfo builders have no
        place for one and keep the source as a literal block. The name is the
        SHA-1 of the block, the same one scripts/render-mermaid-diagrams
        writes, so editing a diagram makes this look for a file that does not
        exist until the script runs again.

        `:alt:` is required and is not part of the hash: a diagram carries
        information, so a screen reader has to be told what it shows, and the
        options are stripped before hashing by the script and by docutils
        alike. `:width:` is not offered -- the figures are drawn to the text
        column, and Sphinx's html_scaled_image_link puts the full-size SVG
        behind every one of them.
        """

        has_content = True
        option_spec = {"alt": directives.unchanged}

        def run(self):
            alt = self.options.get("alt", "").strip()
            if not alt:
                raise self.error(
                    ".. mermaid:: needs an :alt: line saying what the figure "
                    "shows, for readers who cannot see it")

            code = "\n".join(self.content)

            if self.env.app.builder.name != "html":
                node = nodes.literal_block(code, code)
                node["language"] = "text"
                return [node]

            name = hashlib.sha1(code.encode("utf-8")).hexdigest() + ".svg"
            if not os.path.exists(os.path.join(HERE, "diagrams", name)):
                raise self.error(
                    "no doc/diagrams/%s for this diagram: run "
                    "scripts/render-mermaid-diagrams" % name)

            node = nodes.image(uri="/diagrams/" + name, alt=alt)
            node["width"] = "100%"
            return [node]

    app.add_directive("mermaid", Mermaid)
