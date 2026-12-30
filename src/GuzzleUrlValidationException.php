<?php

namespace CraftCms\UrlValidator;

use GuzzleHttp\Exception\RequestException;

/**
 * Thrown by Guzzle middleware when a URL, or any IP address it resolves to, is disallowed.
 */
final class GuzzleUrlValidationException extends RequestException {}
