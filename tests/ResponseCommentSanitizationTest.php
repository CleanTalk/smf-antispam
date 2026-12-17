<?php

class ResponseCommentSanitizationTest extends \PHPUnit\Framework\TestCase
{
    private function sanitize($comment)
    {
        if (!defined('SMF')) {
            define('SMF', 1);
        }
        require_once dirname(__DIR__) . '/cleantalk/cleantalkMod.php';

        return cleantalk_sanitize_response_comment($comment);
    }

    public function testPreservesAllowedMarkup()
    {
        $html = '<div class="notice" style="color: #123456">'
            . '<p class="message">Blocked<br>'
            . '<a href="https://cleantalk.org/help" target="_blank" class="help">Help</a>'
            . '</p><font color="#123456" size="3" style="font-weight: bold">Reason</font></div>';

        $result = $this->sanitize($html);

        foreach (array(
            '<div',
            'class="notice"',
            'class="message"',
            'color:#123456',
            '<p',
            '<br',
            'href="https://cleantalk.org/help"',
            'target="_blank"',
            'class="help"',
            '<font',
            'color="#123456"',
            'size="3"',
            'font-weight:bold',
        ) as $expected) {
            $this->assertNotSame(false, strpos(str_replace(' ', '', $result), str_replace(' ', '', $expected)));
        }
    }

    public function testRemovesUnlistedTagsAndAttributes()
    {
        $result = $this->sanitize(
            '<p id="unlisted" onclick="return false" data-extra="value">'
            . '<strong>Reason</strong><img src="https://example.test/image.png">Text</p>'
        );

        $this->assertSame('<p>ReasonText</p>', $result);
    }

    public function testRejectsUnapprovedSchemesAndTargets()
    {
        $result = $this->sanitize(
            '<a href="data:text/plain,blocked" target="_top">Data</a>'
            . '<a href="javascript:void(0)">Other</a>'
        );

        $this->assertSame('<a>Data</a><a>Other</a>', $result);
    }

    public function testPreservesRelativeAndMailtoLinks()
    {
        foreach (array('/help', 'help', 'mailto:support@example.test') as $href) {
            $result = $this->sanitize('<a href="' . $href . '">Help</a>');

            $this->assertNotSame(false, strpos($result, 'href="' . $href . '"'));
        }
    }

    public function testFiltersCssPropertiesAndValues()
    {
        $result = $this->sanitize(
            '<p style="color: red; made-up-property: value; font-size: invalid">Reason</p>'
        );

        $this->assertNotSame(false, strpos(str_replace(' ', '', $result), 'color:red'));
        $this->assertSame(false, strpos($result, 'made-up-property'));
        $this->assertSame(false, strpos($result, 'font-size'));
    }

    public function testPreservesUtf8AndEntitiesAcrossCalls()
    {
        $html = '<p>' . "\xD0\xA2\xD0\xB5\xD0\xBA\xD1\x81\xD1\x82" . ' &amp; text</p>';

        $this->assertSame($html, $this->sanitize($html));
        $this->assertSame($html, $this->sanitize($html));
        $this->assertSame('', $this->sanitize(''));
    }
}
