import jinja2
# ruleid: jinja2-autoescape-false
e = jinja2.Environment(autoescape=False)
# ok: jinja2-autoescape-false
e = jinja2.Environment(autoescape=True)
