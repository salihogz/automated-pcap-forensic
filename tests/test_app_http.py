"""HTTP okuyucusu: alanlar, parola maskeleme ve düşmanca girdiye dayanıklılık."""
import random
import time

import pytest

from modules.app_layer.http import HttpMessage, read_http


def request(target: str = "/", body: bytes = b"", *headers: str, method: str = "POST") -> bytes:
    head = "\r\n".join([f"{method} {target} HTTP/1.1", "Host: shop.example", *headers])
    return head.encode() + b"\r\n\r\n" + body


def read_body(body: str | bytes) -> HttpMessage:
    message = read_http(request(body=body if isinstance(body, bytes) else body.encode()))
    assert message is not None
    return message


def read_target(target: str) -> HttpMessage:
    message = read_http(request(target, method="GET"))
    assert message is not None
    return message


def test_request_fields():
    message = read_http(
        b"POST /a?b=1 HTTP/1.1\r\nHOST:  shop.example:8080 \r\nUser-Agent: curl/8.0\r\n"
        b"Content-Type: text/plain\r\nContent-Length: 5\r\nHost: ikinci\r\n\r\nhello"
    )

    assert message == HttpMessage(
        is_response=False, method="POST", target="/a?b=1", host="shop.example:8080", user_agent="curl/8.0",
        content_type="text/plain", content_length=5, body_start="hello",
    )


def test_response_fields():
    message = read_http(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-msdownload\r\nContent-Length: 90112\r\n"
        b'Content-Disposition: attachment; filename="fatura.exe"\r\n\r\nMZ\x90\x00\x03\x00\x00\x00\x04\x00'
    )

    assert message == HttpMessage(
        is_response=True, status=200, content_type="application/x-msdownload", content_length=90112,
        body_magic=b"MZ\x90\x00\x03\x00\x00\x00", disposition_filename="fatura.exe",
    )


def test_line_feed_only_headers_are_read():
    message = read_http(b"GET / HTTP/1.0\nHost: a.example\n\ngovde")

    assert (message.host, message.body_start) == ("a.example", "govde")


def test_chunk_size_is_not_taken_for_file_magic():
    message = read_http(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n1f40;x=y\r\nMZ\x90\x00abcdefgh")

    assert message.body_magic == b"MZ\x90\x00abcd"


def test_response_body_text_is_not_stored():
    message = read_http(b'HTTP/1.1 200 OK\r\n\r\n{"access_token":"gizli"}')

    assert message.body_start == ""
    assert not message.has_credentials


@pytest.mark.parametrize("payload", [
    b"", b"G", b"GET", b"GET ", b"get / HTTP/1.1\r\n\r\n", b"GET / HTTP/2.0\r\n\r\n",
    b"GET /anahtar\r\n", b"GET anahtar", b"PRI * HTTP/2.0\r\n\r\n", b"HTTP/1.1", b"HTTP/1.1 20", b"HTTP/1.1 2000 OK",
    b"OPTIONS sip:a@b SIP/2.0\r\n", b"SSH-2.0-OpenSSH_9\r\n", b"\x17\x03\x03\x00\x20" + b"A" * 32,
    b" GET / HTTP/1.1\r\n\r\n", b"USER name\r\n", b"GET  HTTP/1.1\r\n\r\n",
])
def test_other_payloads_return_none(payload: bytes):
    assert read_http(payload) is None


def test_unencoded_spaces_stay_in_target():
    assert read_http(b"GET /?id=1 OR 1=1 HTTP/1.1\r\n\r\n").target == "/?id=1 OR 1=1"


def test_target_cut_by_packet_end_is_kept():
    assert read_http(b"GET /?id=" + b"A" * 1400).target == "/?id=" + "A" * 1400
    assert read_http(b"GET /yarim HTTP/1.1").target == "/yarim"


def test_unknown_method_is_accepted_with_a_complete_line():
    assert read_http(b"DEBUG /x HTTP/1.1\r\n\r\n").method == "DEBUG"
    assert read_http(b"ACL /x HTTP/1.1\r\n\r\n").method == "ACL"
    assert read_http(b"DEBUG /x") is None


def test_header_cut_by_packet_end_is_not_reported():
    message = read_http(b"GET / HTTP/1.1\r\nHost: a.example\r\nUser-Agent: Mozi")

    assert (message.host, message.user_agent) == ("a.example", None)


def test_lengths_are_limited():
    message = read_http(
        b"POST /" + b"a" * 9000 + b" HTTP/1.1\r\nHost: " + b"h" * 900 + b"\r\nUser-Agent: " + b"\x01" * 900
        + b"\r\nContent-Type: " + b"c" * 900 + b"\r\nContent-Disposition: x; filename=" + b"f" * 900
        + b"\r\n\r\n" + b"b" * 5000
    )

    assert len(message.target) == 8192
    assert (len(message.host), len(message.user_agent), len(message.content_type)) == (262, 512, 128)
    assert (len(message.disposition_filename), len(message.body_start)) == (255, 1024)


def test_headers_beyond_the_limit_are_ignored():
    message = read_http(b"GET / HTTP/1.1\r\nX: " + b"a" * 16_384 + b"\r\nHost: a.example\r\n\r\ngovde")

    assert (message.host, message.body_start) == (None, "")


@pytest.mark.parametrize(("value", "expected"), [
    ("0", 0), ("12", 12), ("-1", None), ("+5", None), ("1e3", None), ("5, 5", None), ("", None),
    ("9" * 18, 10**18 - 1), ("9" * 19, None), ("²", None),
])
def test_content_length(value: str, expected: int | None):
    assert read_http(request("/", b"", f"Content-Length: {value}")).content_length == expected


def test_control_characters_are_escaped():
    message = read_http(
        b"GET /\x1b[2J\xff\xc2\x85 HTTP/1.1\r\nUser-Agent: a\x00b\xe2\x80\xaegnp\r\n\r\nx\r\ny\tz"
    )

    assert message.target == "/\\x1b[2J\\xff\\x85"
    assert message.user_agent == "a\\x00b\\u202egnp"
    assert message.body_start == "x\\x0d\\x0ay\\x09z"


@pytest.mark.parametrize(("header", "expected"), [
    ('attachment; filename="a b.exe"', "a b.exe"),
    ("attachment; filename=a.exe; size=3", "a.exe"),
    ("attachment; filename=\"a.txt\"; filename*=UTF-8''%C5%9Fema.exe", "şema.exe"),
    ("attachment; filename*=uydurma''a%20b.exe", "a%20b.exe"),
    (r'attachment; filename="a\"b.exe"', 'a"b.exe'),
    ("attachment; filename*=UTF-8''a%0D%0Ab.exe", "a\\x0d\\x0ab.exe"),
    ("inline", None), ('attachment; filename=""', None), ("attachment; xfilename=a", None),
])
def test_disposition_filename(header: str, expected: str | None):
    payload = f"HTTP/1.1 200 OK\r\nContent-Disposition: {header}\r\n\r\n".encode()

    assert read_http(payload).disposition_filename == expected


@pytest.mark.parametrize("header", ["Authorization: Basic Z2l6bGk=", "proxy-authorization : Bearer Z2l6bGk="])
def test_credential_headers_leave_only_a_flag(header: str):
    message = read_http(request("/", b"", header))

    assert message.has_credentials
    assert "Z2l6bGk" not in repr(message)


def test_credential_header_cut_by_packet_end_is_still_flagged():
    assert read_http(b"GET / HTTP/1.1\r\nAuthorization: Bas").has_credentials


def test_cookie_is_neither_stored_nor_counted():
    message = read_http(request("/", b"", "Cookie: oturum=Z2l6bGk", "Authorization:"))

    assert not message.has_credentials
    assert "Z2l6bGk" not in repr(message)


SECRET_BODIES = [
    "user=ali&password=G1zli&x=1", "passwd=G1zli", "pwd=G1zli", "pw=G1zli", "parola=G1zli", "sifre=G1zli",
    "şifre=G1zli", "%C5%9Fifre=G1zli", "%FEifre=G1zli", "ŞİFRE=G1zli", "TOKEN=G1zli", "api_key=G1zli",
    "client_secret=G1zli", "user%5Bpassword%5D=G1zli", "user[password]=G1zli", "txtPassword1=G1zli",
    "password=on;G1zli", "next=http%3A%2F%2Fa%2F%3Fpassword%3DG1zli%26x%3D1",
    "u=%2Fa%253Fpassword%253DG1zli",
    '{"user":"ali","password":"G1zli"}', '{"password" : "a\\"G1zli"}', '{"password":"a&b,G1zli"}',
    "{'password':'G1zli'}", '{"password":G1zli}', '{"tokens":["a","G1zli"]}', '{"password":"G1zli',
    '"{\\"password\\":\\"G1zli\\"}"', "d=%7B%22password%22%3A%22G1zli%22%7D",
    "d=%7B%22password%22%3A%22a%5C%22G1zli%22%7D", "password: a b, G1zli",
    "<login><password>G1zli</password></login>", '<wsse:Password Type="x#PasswordText">G1zli</wsse:Password>',
    "<Password><![CDATA[G1zli]]></Password>", '<user password="G1zli" id="1"/>', "<password>G1zli",
    '--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nG1zli\r\n--b--',
    '--b\r\nContent-Disposition: form-data; name="password"\r\nContent-Type: text/plain\r\n\r\na\r\nG1zli\r\n--b--',
    "url=ftp://ali:G1zli@host/",
]


@pytest.mark.parametrize("body", SECRET_BODIES)
def test_secret_values_never_reach_the_result(body: str):
    message = read_body(body)

    assert "G1zli" not in repr(message)
    assert "***" in message.body_start
    assert message.has_credentials


@pytest.mark.parametrize("body", SECRET_BODIES)
def test_secret_cut_at_any_point_does_not_leak(body: str):
    """Gövde sınırı parolanın ortasına denk gelebilir."""
    raw = body.encode()
    start = raw.index(b"G1zli")
    for end in range(start + 2, len(raw)):
        assert "G1" not in read_body(raw[:end]).body_start


def test_secrets_in_target_are_masked():
    message = read_target("/giris?user=ali&password=G1zli&x=1")

    assert message.target == "/giris?user=ali&password=***&x=1"
    assert message.has_credentials
    assert not message.masked_value_suspicious
    assert read_target("http://ali:G1zli@host/a").target == "http://***@host/a"


def test_masking_keeps_neighbouring_fields():
    assert read_body("a=1&password=x&b=2&token=y&c=3").body_start == "a=1&password=***&b=2&token=***&c=3"
    assert read_body('{"password":"x","b":2}').body_start == '{"password":"***","b":2}'
    assert read_body("u=%3Fpassword%3Dx%26b%3D2").body_start == "u=%3Fpassword%3D***%26b%3D2"
    assert read_body('<u password="x" id="1"/>').body_start == '<u password="***" id="1"/>'


@pytest.mark.parametrize("body", [
    "q=password&x=1", "password=&x=1", '{"password":""}', "a=1&b=2", "<password></password>",
    "u=http://a.example:8080", "u=http://[::1]", "/password/reset?x=1",
    '--b\r\nContent-Disposition: form-data; name="f"; filename="passwords.txt"\r\n\r\nicerik\r\n--b--',
])
def test_text_without_a_secret_value_is_untouched(body: str):
    message = read_body(body)

    assert message.body_start == body.replace("\r", "\\x0d").replace("\n", "\\x0a")
    assert not message.has_credentials


@pytest.mark.parametrize("value", [
    "' OR 1=1", "%27+OR+1", "%2527", "x;DROP", "x--", "%3Cscript", "<script", "${jndi", "%24%7B", "a%22", "%2D%2D",
])
def test_injection_hidden_by_the_mask_is_flagged(value: str):
    for message in (read_body(f"password={value}&x=1"), read_target(f"/?password={value}&x=1")):
        assert message.masked_value_suspicious
        assert "password=***&x=1" in repr(message)


def test_later_clean_secret_does_not_clear_the_flag():
    assert read_body("password=' OR 1=1&token=abc").masked_value_suspicious


def test_injection_in_structured_bodies_is_flagged():
    assert read_body('{"password":"\' OR 1=1"}').masked_value_suspicious
    assert read_body('{"password":"\\" OR 1=1"}').masked_value_suspicious
    assert read_body("<password>' OR 1=1</password>").masked_value_suspicious


@pytest.mark.parametrize("body", [
    "password=Abc123!&x=1", '{"password":"Abc123"}', "d=%7B%22password%22%3A%22Abc%22%7D", '{"tokens":["a","b"]}',
    '<u password="x" id="1"/>', "<password>Abc</password>", "x='&password=abc",
])
def test_ordinary_secret_is_not_flagged_as_injection(body: str):
    message = read_body(body)

    assert message.has_credentials
    assert not message.masked_value_suspicious


def test_every_truncation_is_safe():
    full = request("/a?password=x", b'{"token":"y"}', "Content-Length: 13", "Content-Disposition: a; filename=b")
    for end in range(len(full) + 1):
        read_http(full[:end])


def test_random_and_corrupted_bytes_never_raise():
    generator = random.Random(4)
    seeds = [request("/?a=1", body.encode(), "Content-Disposition: a; filename*=utf-8''%41") for body in SECRET_BODIES]
    seeds.append(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello")
    for _ in range(4000):
        read_http(generator.randbytes(generator.randrange(80)))
        read_http(b"GET /" + generator.randbytes(60) + b" HTTP/1.1\r\n" + generator.randbytes(60))
        data = bytearray(generator.choice(seeds))
        for _ in range(generator.randrange(1, 6)):
            data[generator.randrange(len(data))] = generator.randrange(256)
        message = read_http(bytes(data))
        if message:
            assert (message.target or "").isprintable()
            assert message.body_start.isprintable()


@pytest.mark.parametrize("unit", [
    "pass", "<pass", "pass]", "pass\t", 'name="pass', 'name=pass"\r\nx', "<a", "://a:", "pass:\"\\", "pass%3D%25", "\n",
    "pass%253", "'pass':[", "pass=\"", "%25",
])
def test_repetitive_input_does_not_blow_up(unit: str):
    """Geri izlemeli bir düzenli ifade tek paketle analizi saatlerce durdurabilirdi."""
    text = unit * (20_000 // len(unit))
    started = time.perf_counter()
    read_body("--" + text)
    read_http(b"GET /" + text.encode())
    read_http(b"HTTP/1.1 200 OK\r\nContent-Disposition: " + text.encode() + b"\r\n\r\n")

    assert time.perf_counter() - started < 0.5
