from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse
from redis import RedisError

from app.csrf import origin_allowed
from app.routers import accounts, admin, auth, external, google, jwt_auth, staff, users

app = FastAPI(title="SecureBank")
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(jwt_auth.router)
for module in (accounts, staff, admin, external, google):
    app.include_router(module.router)


@app.middleware("http")
async def check_origin(request: Request, call_next):
    if not origin_allowed(request):
        return JSONResponse({"detail": "Cross-origin request blocked"}, status_code=403)
    return await call_next(request)


@app.exception_handler(RedisError)
def redis_down(request: Request, exc: RedisError):
    # Fail closed: if we can't check the session, nobody gets in.
    return JSONResponse({"detail": "Auth store unavailable"}, status_code=503)


# Last, so API routes win. Same origin as the API: cookies work and no CORS is needed.
app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True))
