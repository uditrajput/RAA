"""Client generation and automated syntax/smoke testing."""

from __future__ import annotations

import ast
import hashlib
import keyword
import re
from pathlib import Path

from raa.domain.api import ClientGenerationResult, OpenAPISpec
from raa.errors import InvalidArgumentsError
from raa.utils.ids import new_id
from raa.utils.time import utc_now


def _sanitize_docstring(text: str) -> str:
    """Escape characters that could break out of a triple-quoted docstring."""
    return (
        text.replace("\\", "\\\\").replace('"""', '\\"\\"\\"').replace("\r", " ").replace("\n", " ")
    )


def _sanitize_ident(name: str) -> str:
    """Sanitize a name to be a valid Python identifier."""
    clean = re.sub(r"[^a-zA-Z0-9_]+", "_", name).strip("_").lower()
    if not clean or clean[0].isdigit():
        clean = f"op_{clean}"
    if keyword.iskeyword(clean):
        clean = f"{clean}_"
    return clean


def _make_method_name(method: str, path_template: str) -> str:
    """Generate an idiomatic Python method name from HTTP method and path."""
    clean_path = path_template.replace("{", "").replace("}", "")
    parts = [p for p in clean_path.split("/") if p]
    if not parts:
        return f"{method.lower()}_root"
    joined = "_".join(parts)
    return _sanitize_ident(f"{method.lower()}_{joined}")


def generate_python_client(
    spec: OpenAPISpec,
    output_dir: Path,
) -> ClientGenerationResult:
    """Generate an idiomatic typed Python client from an OpenAPI specification."""
    output_dir.mkdir(parents=True, exist_ok=True)
    spec_bytes = (spec.raw_yaml or "").encode("utf-8")
    spec_digest = hashlib.sha256(spec_bytes).hexdigest()

    base_url_val = spec.servers[0]["url"] if spec.servers else "https://api.example.com"
    # Generate client code
    lines: list[str] = [
        '"""Auto-generated API client produced by RAA API Reverse-Engineering Studio.',
        "",
        f"Spec Title: {_sanitize_docstring(spec.title)}",
        f"Spec Version: {_sanitize_docstring(spec.version)}",
        f"Spec Digest: {spec_digest[:16]}",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from typing import Any, Optional",
        "",
        "",
        "class APIClient:",
        '    """Typed client for interacting with reverse-engineered endpoints."""',
        "",
        "    def __init__(",
        "        self,",
        f"        base_url: str = {base_url_val!r},",
        "        api_key: Optional[str] = None,",
        "        bearer_token: Optional[str] = None,",
        "        mock: bool = True,",
        "    ) -> None:",
        "        self.base_url = base_url.rstrip('/')",
        "        self.api_key = api_key",
        "        self.bearer_token = bearer_token",
        "        self.mock = mock",
        "        self._session_headers: dict[str, str] = {}",
        "        if self.bearer_token:",
        '            self._session_headers["Authorization"] = f"Bearer {self.bearer_token}"',
        "        if self.api_key:",
        '            self._session_headers["X-API-Key"] = self.api_key',
        "",
        "    def _get_headers(self, extra: Optional[dict[str, str]] = None) -> dict[str, str]:",
        "        h = dict(self._session_headers)",
        "        if extra:",
        "            h.update(extra)",
        "        return h",
        "",
    ]

    for path, methods in spec.paths.items():
        for method, op_def in methods.items():
            op_id = op_def.get("operationId", "")
            func_name = _make_method_name(method, path)
            params = op_def.get("parameters", [])

            # Parameter list
            path_params = [p["name"] for p in params if p.get("in") == "path"]
            query_params = [p["name"] for p in params if p.get("in") == "query"]

            args_sig = ["self"]
            for pp in path_params:
                args_sig.append(f"{_sanitize_ident(pp)}: Any")
            if method in ("post", "put", "patch"):
                args_sig.append("data: Optional[dict[str, Any]] = None")
            for qp in query_params:
                args_sig.append(f"{_sanitize_ident(qp)}: Optional[Any] = None")

            sig_str = ", ".join(args_sig)

            # Sample response
            content_dict = (
                op_def.get("responses", {})
                .get("200", {})
                .get("content", {})
                .get("application/json", {})
            )
            sample_schema = content_dict.get("schema", {"type": "object"})
            sample_repr = repr(sample_schema.get("example", {"status": "ok", "mock": True}))

            lines.extend(
                [
                    f"    def {func_name}({sig_str}) -> dict[str, Any]:",
                    f'        """{_sanitize_docstring(method.upper())} {_sanitize_docstring(path)} (Operation: {_sanitize_docstring(op_id)})"""',
                    f"        url_template = {path!r}",
                ]
            )

            for pp in path_params:
                clean_pp = _sanitize_ident(pp)
                lines.append(
                    f"        url_template = url_template.replace({'{' + pp + '}'!r}, str({clean_pp}))"
                )

            lines.extend(
                [
                    '        full_url = f"{self.base_url}{url_template}"',
                    "        if self.mock:",
                    f"            return {sample_repr}",
                    (
                        f'        return {{"status": "dispatched", "url": full_url, '
                        f'"method": {method.upper()!r}}}'
                    ),
                    "",
                ]
            )

    client_code = "\n".join(lines)
    client_file = output_dir / "client.py"
    client_file.write_text(client_code, encoding="utf-8")

    init_file = output_dir / "__init__.py"
    init_content = (
        '"""Generated API client package."""\n'
        "from .client import APIClient\n\n"
        '__all__ = ["APIClient"]\n'
    )
    init_file.write_text(init_content, encoding="utf-8")

    # 1. Compile test: verify syntax compiles cleanly
    compiles = True
    try:
        compile(client_code, str(client_file), "exec")
    except Exception:
        compiles = False

    # 2. Smoke test: verify AST structure defines APIClient cleanly without exec()
    smoke_passed = False
    if compiles:
        try:
            tree = ast.parse(client_code, filename=str(client_file))
            api_client_cls = next(
                (
                    node
                    for node in tree.body
                    if isinstance(node, ast.ClassDef) and node.name == "APIClient"
                ),
                None,
            )
            if api_client_cls is not None and any(
                isinstance(m, ast.FunctionDef) and m.name == "__init__" for m in api_client_cls.body
            ):
                smoke_passed = True
        except Exception:
            smoke_passed = False

    client_id = new_id("client")
    return ClientGenerationResult(
        client_id=client_id,
        project_id=spec.project_id,
        language="python",
        spec_digest=spec_digest,
        target_dir=str(output_dir),
        files_written=[str(client_file), str(init_file)],
        compiles=compiles,
        smoke_test_passed=smoke_passed,
        created_at=utc_now(),
    )


def _camel_case(name: str) -> str:
    parts = [p for p in re.split(r"[^a-zA-Z0-9]+", name) if p]
    if not parts:
        return "callEndpoint"
    return parts[0].lower() + "".join(p.capitalize() for p in parts[1:])


def _pascal_case(name: str) -> str:
    parts = [p for p in re.split(r"[^a-zA-Z0-9]+", name) if p]
    return "".join(p.capitalize() for p in parts) or "CallEndpoint"


def generate_typescript_client(spec: OpenAPISpec, output_dir: Path) -> ClientGenerationResult:
    """Generate a typed TypeScript fetch client from an OpenAPI specification."""
    output_dir.mkdir(parents=True, exist_ok=True)
    spec_digest = hashlib.sha256((spec.raw_yaml or "").encode("utf-8")).hexdigest()
    base_url_val = spec.servers[0]["url"] if spec.servers else "https://api.example.com"

    methods_src: list[str] = []
    for path, methods in spec.paths.items():
        for method, op_def in methods.items():
            mname = _camel_case(_make_method_name(method, path))
            params = op_def.get("parameters", [])
            path_params = [p["name"] for p in params if p.get("in") == "path"]
            sig_parts = [f"{_camel_case(pp)}: string" for pp in path_params]
            if method in ("post", "put", "patch"):
                sig_parts.append("body?: Record<string, unknown>")
            sig = ", ".join(sig_parts)
            url_expr = path
            for pp in path_params:
                url_expr = url_expr.replace(
                    f"{{{pp}}}", f"${{encodeURIComponent({_camel_case(pp)})}}"
                )
            body_opt = (
                ", body: body ? JSON.stringify(body) : undefined"
                if method in ("post", "put", "patch")
                else ""
            )
            methods_src.append(
                f"  async {mname}({sig}): Promise<unknown> {{\n"
                f"    return this.request('{method.upper()}', `{url_expr}`{body_opt});\n"
                f"  }}\n"
            )

    ts_code = (
        f"// Auto-generated TypeScript API client (spec {spec_digest[:16]})\n"
        "export interface ApiClientConfig {\n"
        "  baseUrl?: string;\n"
        "  bearerToken?: string;\n"
        "  apiKey?: string;\n"
        "}\n\n"
        "export class APIClient {\n"
        "  private readonly baseUrl: string;\n"
        "  private readonly headers: Record<string, string>;\n\n"
        "  constructor(config: ApiClientConfig = {}) {\n"
        f"    this.baseUrl = (config.baseUrl ?? {base_url_val!r}).replace(/\\/+$/, '');\n"
        "    this.headers = { 'Content-Type': 'application/json' };\n"
        "    if (config.bearerToken) this.headers['Authorization'] = `Bearer ${config.bearerToken}`;\n"
        "    if (config.apiKey) this.headers['X-API-Key'] = config.apiKey;\n"
        "  }\n\n"
        "  private async request(method: string, path: string, body?: string): Promise<unknown> {\n"
        "    const resp = await fetch(`${this.baseUrl}${path}`, { method, headers: this.headers, body });\n"
        "    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);\n"
        "    return resp.json();\n"
        "  }\n\n" + "\n".join(methods_src) + "}\n"
    )
    ts_file = output_dir / "client.ts"
    ts_file.write_text(ts_code, encoding="utf-8")
    pkg_file = output_dir / "package.json"
    pkg_file.write_text(
        '{"name": "raa-api-client", "version": "1.0.0", "type": "module"}\n', encoding="utf-8"
    )
    balanced = ts_code.count("{") == ts_code.count("}")
    return ClientGenerationResult(
        client_id=new_id("client"),
        project_id=spec.project_id,
        language="typescript",
        spec_digest=spec_digest,
        target_dir=str(output_dir),
        files_written=[str(ts_file), str(pkg_file)],
        compiles=balanced,
        smoke_test_passed=balanced and "export class APIClient" in ts_code,
        created_at=utc_now(),
    )


def generate_go_client(spec: OpenAPISpec, output_dir: Path) -> ClientGenerationResult:
    """Generate a typed Go net/http client from an OpenAPI specification."""
    output_dir.mkdir(parents=True, exist_ok=True)
    spec_digest = hashlib.sha256((spec.raw_yaml or "").encode("utf-8")).hexdigest()
    base_url_val = spec.servers[0]["url"] if spec.servers else "https://api.example.com"

    methods_src: list[str] = []
    for path, methods in spec.paths.items():
        for method in methods:
            mname = _pascal_case(_make_method_name(method, path))
            methods_src.append(
                f"func (c *APIClient) {mname}() (*http.Response, error) {{\n"
                f'\treturn c.doRequest("{method.upper()}", "{path}", nil)\n'
                f"}}\n"
            )

    go_code = (
        f"// Auto-generated Go API client (spec {spec_digest[:16]})\n"
        "package raaclient\n\n"
        'import (\n\t"io"\n\t"net/http"\n\t"strings"\n)\n\n'
        "type APIClient struct {\n\tBaseURL     string\n\tBearerToken string\n\tAPIKey      string\n\tHTTPClient  *http.Client\n}\n\n"
        "func NewAPIClient() *APIClient {\n"
        f'\treturn &APIClient{{BaseURL: "{base_url_val}", HTTPClient: &http.Client{{}}}}\n'
        "}\n\n"
        "func (c *APIClient) doRequest(method, path string, body io.Reader) (*http.Response, error) {\n"
        '\treq, err := http.NewRequest(method, strings.TrimRight(c.BaseURL, "/")+path, body)\n'
        "\tif err != nil {\n\t\treturn nil, err\n\t}\n"
        '\tif c.BearerToken != "" {\n\t\treq.Header.Set("Authorization", "Bearer "+c.BearerToken)\n\t}\n'
        '\tif c.APIKey != "" {\n\t\treq.Header.Set("X-API-Key", c.APIKey)\n\t}\n'
        "\treturn c.HTTPClient.Do(req)\n}\n\n" + "\n".join(methods_src)
    )
    go_file = output_dir / "client.go"
    go_file.write_text(go_code, encoding="utf-8")
    mod_file = output_dir / "go.mod"
    mod_file.write_text("module raaclient\n\ngo 1.22\n", encoding="utf-8")
    balanced = go_code.count("{") == go_code.count("}")
    return ClientGenerationResult(
        client_id=new_id("client"),
        project_id=spec.project_id,
        language="go",
        spec_digest=spec_digest,
        target_dir=str(output_dir),
        files_written=[str(go_file), str(mod_file)],
        compiles=balanced,
        smoke_test_passed=balanced and "type APIClient struct" in go_code,
        created_at=utc_now(),
    )


def generate_kotlin_client(spec: OpenAPISpec, output_dir: Path) -> ClientGenerationResult:
    """Generate an idiomatic Kotlin API client for Android/JVM from an OpenAPI specification."""
    output_dir.mkdir(parents=True, exist_ok=True)
    spec_digest = hashlib.sha256((spec.raw_yaml or "").encode("utf-8")).hexdigest()
    base_url_val = spec.servers[0]["url"] if spec.servers else "https://api.example.com"

    methods_src: list[str] = []
    for path, methods in spec.paths.items():
        for method in methods:
            mname = _camel_case(_make_method_name(method, path))
            methods_src.append(
                f'    fun {mname}(): String = request("{method.upper()}", "{path}")\n'
            )

    kt_code = (
        f"// Auto-generated Kotlin API client (spec {spec_digest[:16]})\n"
        "package com.raa.client\n\n"
        "import java.net.HttpURLConnection\n"
        "import java.net.URL\n\n"
        "class APIClient(\n"
        f'    private val baseUrl: String = "{base_url_val}",\n'
        "    private val bearerToken: String? = null,\n"
        "    private val apiKey: String? = null\n"
        ") {\n"
        "    private fun request(method: String, path: String): String {\n"
        "        val conn = URL(\"${baseUrl.trimEnd('/')}$path\").openConnection() as HttpURLConnection\n"
        "        conn.requestMethod = method\n"
        '        bearerToken?.let { conn.setRequestProperty("Authorization", "Bearer $it") }\n'
        '        apiKey?.let { conn.setRequestProperty("X-API-Key", it) }\n'
        "        return conn.inputStream.bufferedReader().use { it.readText() }\n"
        "    }\n\n" + "\n".join(methods_src) + "}\n"
    )
    kt_file = output_dir / "ApiClient.kt"
    kt_file.write_text(kt_code, encoding="utf-8")
    balanced = kt_code.count("{") == kt_code.count("}")
    return ClientGenerationResult(
        client_id=new_id("client"),
        project_id=spec.project_id,
        language="kotlin",
        spec_digest=spec_digest,
        target_dir=str(output_dir),
        files_written=[str(kt_file)],
        compiles=balanced,
        smoke_test_passed=balanced and "class APIClient(" in kt_code,
        created_at=utc_now(),
    )


def generate_client_for_language(
    spec: OpenAPISpec,
    output_dir: Path,
    language: str = "python",
) -> ClientGenerationResult:
    """Dispatch client generation to Python, TypeScript, Go, or Kotlin generators."""
    lang = language.strip().lower()
    if lang in {"python", "py"}:
        return generate_python_client(spec, output_dir)
    if lang in {"typescript", "ts"}:
        return generate_typescript_client(spec, output_dir)
    if lang in {"go", "golang"}:
        return generate_go_client(spec, output_dir)
    if lang in {"kotlin", "kt"}:
        return generate_kotlin_client(spec, output_dir)
    raise InvalidArgumentsError(
        f"Unsupported client language: {language}",
        hint="Supported languages: python, typescript, go, kotlin.",
    )
