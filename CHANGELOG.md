# Changelog

## Unreleased

- Changed `GuzzleMiddleware` to throw `GuzzleUrlValidationException` instead of plain `UrlValidationException` to comply with PSR-18. ([#14](https://github.com/craftcms/url-validator/pull/14))

## 1.3.0 - 2026-12-21

- Added the `allowLoopbackForPrivateHosts` option, which lets the hosts in `allowedPrivateHosts` also resolve to loopback addresses. ([#11](https://github.com/craftcms/url-validator/pull/11))
- Hostnames that DNS can’t resolve are now looked up in the hosts file. ([craftcms/feed-me#1810](https://github.com/craftcms/feed-me/issues/1810), [#11](https://github.com/craftcms/url-validator/pull/11))

## 1.2.0 - 2026-10-09 

- Added `UrlValidator::curlResolve()`.
- Added `GuzzleMiddleware`, which validates and pins every request a Guzzle client sends, including redirects.
- Added the `allowedPrivateHosts` option, which lets specific hostnames resolve to private IP addresses.
- Added the `disallowedIpv6Addresses` option. By default, it blocks the AWS and GCP IPv6 metadata addresses.

## 1.1.0 - 2026-07-06

- Added an `$options` argument to the `UrlValidator` constructor. ([#2](https://github.com/craftcms/url-validator/pull/2))

## 1.0.0 - 2026-06-15

- Initial release
