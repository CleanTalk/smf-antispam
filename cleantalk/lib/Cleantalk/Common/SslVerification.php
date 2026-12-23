<?php

namespace Cleantalk\Common;

/**
 * Applies SSL certificate verification to outgoing cURL requests
 * and reports certificate verification failures to the CMS layer.
 */
class SslVerification
{
    /**
     * cURL error codes caused by certificate verification problems:
     * 51 - PEER_FAILED_VERIFICATION (old cURL), 60 - SSL_CACERT / PEER_FAILED_VERIFICATION,
     * 77 - SSL_CACERT_BADFILE, 83 - SSL_ISSUERERROR
     */
    const CERT_ERRNOS = array(51, 60, 77, 83);

    /**
     * Callable receiving an error string on a certificate failure or null on a successful request.
     *
     * @var callable|null
     */
    public static $handler = null;

    /**
     * Turns on peer and host verification. Uses the custom CA bundle only if it is given,
     * otherwise cURL uses the system default CA store.
     *
     * @param resource|\CurlHandle $ch
     * @param string $ca_path
     */
    public static function applyCurlOptions($ch, $ca_path = '')
    {
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
        curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);

        $ca_path = self::getCaPath($ca_path);
        if ($ca_path) {
            curl_setopt($ch, CURLOPT_CAINFO, $ca_path);
        }
    }

    /**
     * @param string $ca_path
     *
     * @return string Readable custom CA bundle path or empty string
     */
    public static function getCaPath($ca_path = '')
    {
        if (!$ca_path && defined('CLEANTALK_CASERT_PATH')) {
            $ca_path = CLEANTALK_CASERT_PATH;
        }

        return $ca_path && is_readable($ca_path) ? $ca_path : '';
    }

    /**
     * @param int $curl_errno
     *
     * @return bool
     */
    public static function isCertError($curl_errno)
    {
        return in_array((int)$curl_errno, self::CERT_ERRNOS, true);
    }

    /**
     * Reports the final outcome of a request to the CleanTalk servers.
     *
     * @param bool $success Whether the request succeeded
     * @param int $curl_errno Last cURL error code
     * @param string $curl_error Last cURL error message
     */
    public static function report($success, $curl_errno = 0, $curl_error = '')
    {
        if (!is_callable(self::$handler)) {
            return;
        }

        if ($success) {
            call_user_func(self::$handler, null);
        } elseif (self::isCertError($curl_errno)) {
            call_user_func(self::$handler, 'cURL error ' . (int)$curl_errno . ': ' . $curl_error);
        }
    }
}
