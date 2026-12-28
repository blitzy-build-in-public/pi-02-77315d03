"""Billing handler for service-two."""


def handle(request):
    return {"status": "ok", "service": "billing", "path": request.get("path", "/")}
