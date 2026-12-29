"""Navigate provider interactions without following redirects to the relying party."""
from html.parser import HTMLParser
import re
import urllib.parse


class InteractionForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None
        self.prompt = None
        self.in_form = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form' and attrs.get('method', '').lower() == 'post':
            self.in_form = True
            self.action = attrs.get('action')
        elif self.in_form and tag == 'input' and attrs.get('name') == 'prompt':
            self.prompt = attrs.get('value')

    def handle_endtag(self, tag):
        if tag == 'form':
            self.in_form = False


def interaction_form(page):
    form = InteractionForm()
    form.feed(page)
    assert form.action and re.fullmatch(r'/interaction/[A-Za-z0-9_-]+', form.action), form.action
    assert form.prompt in ('login', 'consent'), form.prompt
    return form.action, form.prompt


def follow_interaction(base, response, get):
    """Follow only a provider-owned interaction URL, preserving the caller's cookie jar."""
    status, page, headers = response
    assert status == 303, (status, page[:200])
    location = urllib.parse.urljoin(base + '/', headers['Location'])
    target = urllib.parse.urlsplit(location)
    provider = urllib.parse.urlsplit(base)
    assert (target.scheme, target.netloc) == (provider.scheme, provider.netloc), location
    assert not target.query and not target.fragment, location
    assert re.fullmatch(r'/interaction/[A-Za-z0-9_-]+', target.path), location
    status, page, headers = get(location)
    assert status == 200, (status, page[:200])
    action, _ = interaction_form(page)
    assert action == target.path, (action, target.path)
    return status, page, headers


def interaction_id(page):
    action, _ = interaction_form(page)
    return action.rsplit('/', 1)[1]


def resume_interaction(base, response, get):
    """Follow a successful submission only to the provider's resume route."""
    status, _, headers = response
    if status != 303 or not headers.get('Location'):
        return response
    target = urllib.parse.urlsplit(urllib.parse.urljoin(base + '/', headers['Location']))
    provider = urllib.parse.urlsplit(base)
    if ((target.scheme, target.netloc) != (provider.scheme, provider.netloc)
            or not re.fullmatch(r'/auth/[A-Za-z0-9_-]+', target.path)):
        return response
    assert not target.query and not target.fragment
    return get(urllib.parse.urlunsplit(target))
