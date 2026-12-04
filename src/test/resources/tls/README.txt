Test-only certificates for the SSL-bump proxy tests (GremlinThroughProxyTest).
bump-ca.pem: the proxy CA. bumped-gremlin.p12 (password changeit): the certificate the proxy
presents for gremlin.test, signed by bump-ca.pem. other-ca.pem: an unrelated CA.
No private key of a CA is kept. Valid for 100 years.
