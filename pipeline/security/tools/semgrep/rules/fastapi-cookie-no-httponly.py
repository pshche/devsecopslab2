from fastapi import Response
r = Response()
# ruleid: fastapi-cookie-no-httponly
r.set_cookie(key="s", value="v")
# ok: fastapi-cookie-no-httponly
r.set_cookie(key="s", value="v", httponly=True)
