<?php

declare(strict_types=1);

use CraftCms\UrlValidator\UrlValidationException;
use CraftCms\UrlValidator\UrlValidator;

// These tests use the real resolver. The run-tests workflow adds this name to /etc/hosts.
// `.test` is reserved (RFC 6761), so DNS never answers for it, and only the hosts file can resolve it.
const HOSTS_FILE_HOST = 'hosts-file-only.url-validator.test';

$notInHostsFile = ! getenv('GITHUB_ACTIONS') && gethostbynamel(HOSTS_FILE_HOST) === false;
$skipMessage = 'Add “127.0.0.1 '.HOSTS_FILE_HOST.'” to /etc/hosts to run this test.';

it('resolves hostnames that are only in the hosts file', function () {
    $validator = new UrlValidator(options: [
        'allowedPrivateHosts' => [HOSTS_FILE_HOST],
        'allowLoopbackForPrivateHosts' => true,
    ]);

    expect($validator->validate('http://'.HOSTS_FILE_HOST.'/'))->toBe(['127.0.0.1']);
})->skip($notInHostsFile, $skipMessage);

it('validates the IPs found in the hosts file', function () {
    expect(fn () => (new UrlValidator)->validate('http://'.HOSTS_FILE_HOST.'/'))
        ->toThrow(UrlValidationException::class, 'resolves to an invalid IP address');
})->skip($notInHostsFile, $skipMessage);

it('rejects hostnames that neither DNS nor the hosts file resolve', function () {
    // `.invalid` is reserved (RFC 6761), so it never resolves
    expect(fn () => (new UrlValidator)->validate('http://nothing.invalid/'))
        ->toThrow(UrlValidationException::class, 'could not be resolved to an IP address');
});
