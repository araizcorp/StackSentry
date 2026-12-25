from stacksentry.signatures import detect, load_signatures
from stacksentry.vulnerabilities import correlate


def test_detects_version_with_evidence():
    detections = detect(load_signatures(), {
        "headers": {"server": "Microsoft-IIS/10.0", "x-powered-by": "ASP.NET"},
        "cookies": {}, "html": "", "scripts": {},
    })
    iis = next(item for item in detections if item.technology == "Microsoft IIS")
    assert iis.version == "10.0"
    assert iis.confidence == "HIGH"
    assert len(iis.evidence) == 2


def test_unknown_version_is_not_confirmed():
    detections = detect(load_signatures(), {
        "headers": {}, "cookies": {}, "html": "", "scripts": {"0": "/js/jquery.min.js"},
    })
    jquery = next(item for item in detections if item.technology == "jQuery")
    assert jquery.version is None


def test_whatweb_example_detects_versions_and_stack():
    html = '''<!doctype html><html><head>
    <link href="/css/bootstrap/3.0.0/bootstrap.min.css" rel="stylesheet">
    <script src="https://ajax.googleapis.com/ajax/libs/jquery/1.10.2/jquery.min.js"></script>
    <script src="/js/modernizr.custom.js"></script></head></html>'''
    detections = detect(load_signatures(), {
        "headers": {"server": "Apache/2.4.41 (Ubuntu)"},
        "cookies": {}, "html": html,
        "scripts": {
            "0": "https://ajax.googleapis.com/ajax/libs/jquery/1.10.2/jquery.min.js",
            "1": "/js/modernizr.custom.js",
        },
        "url": "http://10.129.151.2/index.php?page=home.html",
    })
    found = {item.technology: item.version for item in detections}
    assert found["Apache HTTP Server"] == "2.4.41"
    assert found["jQuery"] == "1.10.2"
    assert found["Bootstrap"] == "3.0.0"
    assert {"Ubuntu Linux", "Modernizr", "HTML5", "Google Hosted Libraries", "PHP"} <= found.keys()
    exposures = correlate(detections)
    confirmed = {item.identifier for item in exposures if item.status == "CONFIRMED"}
    assert {"CVE-2020-11022", "CVE-2020-11023", "CVE-2019-8331"} <= confirmed

