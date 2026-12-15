from fastapi import Response
r = Response()
# ruleid: fastapi-cookie-no-secure
r.set_cookie(key="s", value="v")
# ok: fastapi-cookie-no-secure
r.set_cookie(key="s", value="v", secure=True)
