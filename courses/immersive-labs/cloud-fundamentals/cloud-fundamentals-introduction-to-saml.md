# Cloud Fundamentals: Introduction to SAML

## SAML enables Single Sign-On

Security Assertion Markup Language (SAML) is a standard that enables Single Sign-On (SSO): a user authenticates once with an identity provider, and that already-authenticated identity is shared with other services to grant access without a separate login. Common SSO providers include Google, Active Directory, and [Keycloak](https://www.keycloak.org/).

## So what is SAML?

SAML defines a standardized set of communications between an identity provider (IdP) and a service provider (SP), built on Extensible Markup Language (XML) so it remains agnostic to the programming language either provider is written in. Where HTML tags define how data is displayed, SAML's XML tags define how data is structured and stored, using a mutually agreed tag set to enable interoperability between providers.

The following example shows a signed, partially encrypted SAML response; tags such as `saml:Issuer` and `xenc:CipherValue` let a reader locate the issuer identity and the encrypted assertion payload without parsing the full document.

```xml
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a17ff2e91b6c3d0f8a25b6ac10f2df9b4523e19abc" Version="2.0" IssueInstant="2020-12-14T06:43:28Z" Destination="http://SecureMail.net/index.php?acs" InResponseTo="AcmeIdP_7d2f9401b3ec5477fa1298bd7e60">
  <saml:Issuer>http://MailOps.net/metadata.php</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </samlp:Status>
  <saml:EncryptedAssertion>
    <xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" Type="http://www.w3.org/2001/04/xmlenc#Element">
      <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
      <dsig:KeyInfo xmlns:dsig="http://www.w3.org/2000/09/xmldsig#">
        <xenc:EncryptedKey>
          <xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-1_5"/>
          <xenc:CipherData>
            <xenc:CipherValue>a1Bq7Fz...v72Mk9=</xenc:CipherValue>
          </xenc:CipherData>
        </xenc:EncryptedKey>
      </dsig:KeyInfo>
      <xenc:CipherData>
        <xenc:CipherValue>Rk4Lm901Xq...HqZp3xT8=</xenc:CipherValue>
      </xenc:CipherData>
    </xenc:EncryptedData>
  </saml:EncryptedAssertion>
</samlp:Response>
```

## How does SSO work with SAML?

The SAML SSO flow involves two roles: the service provider (SP), which hosts the resource the user is trying to reach (ranging from a protected file server resource to an external SaaS application), and the identity provider (IdP), which verifies the user's identity. The SP and IdP maintain a predefined trust relationship, with the SP validating certificates it receives from the IdP against a known certificate fingerprint.

1. The user requests a protected resource from the SP.
2. The SP redirects the unauthenticated user to the IdP, via the browser, with a SAML authentication request containing the user's origin (e.g., IP address).
3. The IdP sends a login page to the user's origin.
4. The user's credentials are checked against a user database or an identity solution such as Active Directory.
5. The user database sends a verification response to the IdP.
6. The IdP sends a signed authentication response to the user, redirecting them to the SP. This response is an XML document containing identifying details (e.g., username or email), never secret credentials such as passwords or keys, and is signed with a certificate.
7. The SP validates the signature on the SAML response and logs the user in.

## Why SSO and SAML are used

* Reduces phishing exposure, since users enter credentials at a single IdP rather than at every application.
* Improves user experience by speeding up authentication and reducing the number of credentials a user must remember, lowering the likelihood of weak, reused passwords.
* Centralizes user management: organizations already tracking identity through a federated solution such as Active Directory can extend that same session to log users into other SaaS applications.
* Provides open interoperability between IdPs and SPs regardless of implementation language, since SAML is language-agnostic.
* Gives organizations more control over SSO credentials than alternative methods, since they can build an in-house SAML IdP/SP pair or adopt an open source IdP such as Keycloak.
* Confines authentication to the secure IdP, so credentials are sent to a single point and can remain within a firewall boundary, removing the need to synchronize credentials across multiple directories or services.

***
