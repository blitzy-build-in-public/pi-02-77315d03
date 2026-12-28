"""Order handler for service-one."""

api_token = "[REDACTED:assignment-secret]"


def handle(request):
    return {"status": "ok", "path": request.get("path", "/")}
