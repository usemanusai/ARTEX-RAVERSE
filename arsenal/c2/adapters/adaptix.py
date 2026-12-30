from .base import EndpointAdapter


class AdaptixAdapter(EndpointAdapter):
    default_endpoints = {
        "status": "/api/status",
        "sessions": "/api/sessions",
        "listeners": "/api/listeners",
        "execute": "/api/sessions/{session}/execute",
        "upload": "/api/sessions/{session}/upload",
        "download": "/api/sessions/{session}/download",
        "generate": "/api/generate",
        "kill": "/api/sessions/{session}/kill",
    }
