import json
from pathlib import Path

from botocore.exceptions import ClientError


class FixturePaginator:
    def __init__(self, service, operation, definition, call_log):
        self.service = service
        self.operation = operation
        self.definition = definition
        self.call_log = call_log

    def paginate(self, **kwargs):
        self.call_log.append({
            "service": self.service,
            "operation": self.operation,
            "kind": "paginate",
            "kwargs": kwargs,
        })
        error = self.definition.get("error")
        if error:
            raise ClientError(
                {"Error": {"Code": error["code"], "Message": error["message"]}},
                self.operation,
            )
        yield from self.definition.get("pages", [])


class FixtureClient:
    def __init__(self, service, operations, call_log):
        self.service = service
        self.operations = operations
        self.call_log = call_log

    def get_paginator(self, operation):
        if operation not in self.operations:
            raise KeyError(f"No fixture for {self.service}.{operation}")
        return FixturePaginator(self.service, operation, self.operations[operation], self.call_log)

    def __getattr__(self, operation):
        if operation not in self.operations:
            raise AttributeError(operation)

        def invoke(**kwargs):
            definition = self.operations[operation]
            self.call_log.append({
                "service": self.service,
                "operation": operation,
                "kind": "call",
                "kwargs": kwargs,
            })
            error = definition.get("error")
            if error:
                raise ClientError(
                    {"Error": {"Code": error["code"], "Message": error["message"]}},
                    operation,
                )
            responses = definition.get("responses")
            if responses is not None:
                match_key = definition.get("match_key")
                response_key = str(kwargs.get(match_key)) if match_key else "default"
                if response_key not in responses:
                    raise KeyError(f"No response fixture for {self.service}.{operation}: {response_key}")
                response = responses[response_key]
                if isinstance(response, dict) and "__error__" in response:
                    item_error = response["__error__"]
                    raise ClientError(
                        {"Error": {"Code": item_error["code"], "Message": item_error["message"]}},
                        operation,
                    )
                return response
            return definition.get("response", {})

        return invoke


class FixtureSession:
    def __init__(self, fixture):
        self.fixture = fixture
        self.call_log = []

    @classmethod
    def from_file(cls, path):
        with Path(path).open("r", encoding="utf-8") as handle:
            return cls(json.load(handle))

    def client(self, service_name, **kwargs):
        services = self.fixture.get("services", {})
        if service_name not in services:
            raise KeyError(f"No fixture service: {service_name}")
        return FixtureClient(
            service_name,
            services[service_name].get("operations", {}),
            self.call_log,
        )
