from .base import EndpointAdapter


class CobaltStrikeAdapter(EndpointAdapter):
    default_endpoints = {
        "status": "/api/status",
        "sessions": "/api/beacons",
        "listeners": "/api/listeners",
        "execute": "/api/beacons/{session}/execute",
        "upload": "/api/beacons/{session}/upload",
        "download": "/api/beacons/{session}/download",
        "generate": "/api/payloads/generate",
        "kill": "/api/beacons/{session}/kill",
    }
