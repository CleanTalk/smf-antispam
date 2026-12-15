<?php

/**
 * This is project's console commands configuration for Robo task runner.
 *
 * @see http://robo.li/
 */
class RoboFile extends \Robo\Tasks
{
    const PACKAGE = 'antispam_cleantalk_smf';
    const VERSION = '2.38';

    const SMF_VERSION = '2.0.19'; // for forumPrepare

    /**
     * Build SMF zip-package
     */
    public function build()
    {
        $this->taskFileSystemStack()
            ->mkdir($this->getBuildDir())
            ->run();

        $this->taskCleanDir($this->getBuildDir())
            ->run();

        $this->createModArchive();
    }

    /**
     * Prepare clean SMF forum
     */
    public function forumPrepare()
    {
        $version = $this->askDefault("SMF Core Version", self::SMF_VERSION);

        // download
        $zipFile = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'smf-' . $version . '.zip';
        if (!file_exists($zipFile)) {
            $url = 'http://download.simplemachines.org/index.php/smf_' . str_replace('.', '-', $version) . '_install.zip';
            file_put_contents($zipFile, fopen($url, 'r'));
        }
        // clean dir
        $dir = $this->askDefault("Install directory path", '/var/www/html/smf');
        if (is_dir($dir)) {
            $clean = $this->askDefault('Directory exists. Clean ' . $dir, 'y');
            if ($clean == 'y') {
                $this->taskCleanDir([$dir])->run();
            }
        }
        // extract
        $zip = new ZipArchive;
        if ($zip->open($zipFile) === true) {
            $zip->extractTo($dir);
            $zip->close();
            $this->say('Extracted ' . $zipFile);
        }

        // fix file and folder access
        $this->taskExecStack()
            ->stopOnFail()
            ->exec('chown www-data:www-data -R ' . $dir)
            ->exec('chmod og+rwx -R ' . $dir)
            ->run();

        //database
        $dbName = $this->askDefault("MySQL DB_NAME", 'smf');
        $rootPassword = $this->askDefault("MySQL root password", '');

        $dbh = new PDO('mysql:host=localhost', 'root', $rootPassword);
        $dbh->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $dbh->query("DROP DATABASE IF EXISTS $dbName");
        $dbh->query("CREATE DATABASE $dbName");
        $this->say('Created schema ' . $dbName);
    }

    public function versionInc()
    {
        //@todo
    }

    /**
     * Version checks
     */
    public function versionCheck()
    {
        do {
            $version = $this->ask('Check for version, example 1.51');
            $version = trim($version);
        } while (empty($version));
        $errors = [];
        if (!preg_match('#\<version\>' . preg_quote($version) . '\<\/version\>#m', file_get_contents(__DIR__ . DIRECTORY_SEPARATOR . 'package-info.xml'))) {
            $errors[] = 'Not found tag <version> in package-info.xml';
        }
        if (!preg_match('#Version: ' . preg_quote($version) . "\n#m", file_get_contents(__DIR__ . DIRECTORY_SEPARATOR . 'readme.txt'))) {
            $errors[] = 'Not found version in readme.txt';
        }
        if (!preg_match('#Version ' . preg_quote($version) . " #m", file_get_contents(__DIR__ . DIRECTORY_SEPARATOR . 'CHANGELOG'))) {
            $errors[] = 'Not found version in CHANGELOG';
        }
        $ctVersion = str_replace('.', '', $version);
        if (!preg_match("#'smf-" . preg_quote($ctVersion) . "'\);#m", file_get_contents( __DIR__ . DIRECTORY_SEPARATOR . '/cleantalk/cleantalkMod.php' ))) {
            $errors[] = 'Not found CT_AGENT_VERSION in cleantalkMod.php';
        }
        if (count($errors)) {
            $this->say("***ERRORS***\n" . implode("\n", $errors));
        } else {
            $this->say("All OK");
        }
    }

    private function createModArchive()
    {
        if (!is_file(__DIR__ . '/cleantalk/vendor/autoload.php')) {
            throw new RuntimeException('Install runtime dependencies first: composer --working-dir=cleantalk install --no-dev --prefer-dist');
        }

        $zip = new ZipArchive();
        $filename = self::PACKAGE . '-' . self::VERSION . '.zip';
        if ($zip->open($this->getBuildDir() . DIRECTORY_SEPARATOR . $filename, ZipArchive::CREATE) !== true) {
            throw new RuntimeException('Zip create error');
        }
        foreach (array('*.php', '*.xml', '*.txt', 'languages/*.xml', 'upgrades/*.*') as $pattern) {
            $matches = glob(__DIR__ . DIRECTORY_SEPARATOR . $pattern);
            if ($matches === false) {
                throw new RuntimeException('Could not find files for zip: ' . $pattern);
            }
            foreach ($matches as $file) {
                if (!is_file($file) || $file === __FILE__) {
                    continue;
                }
                $relativePath = str_replace(
                    DIRECTORY_SEPARATOR,
                    '/',
                    substr($file, strlen(__DIR__) + 1)
                );
                if (!$zip->addFile($file, $relativePath)) {
                    throw new RuntimeException('Could not add file to zip: ' . $relativePath);
                }
            }
        }
        $sourceDir = __DIR__ . DIRECTORY_SEPARATOR . 'cleantalk';
        $files = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($sourceDir, FilesystemIterator::SKIP_DOTS)
        );
        foreach ($files as $file) {
            if ($file->isFile()) {
                $relativePath = 'cleantalk/' . str_replace(
                    DIRECTORY_SEPARATOR,
                    '/',
                    substr($file->getPathname(), strlen($sourceDir) + 1)
                );
                if (!$zip->addFile($file->getPathname(), $relativePath)) {
                    throw new RuntimeException('Could not add file to zip: ' . $relativePath);
                }
            }
        }
        if (!$zip->close()) {
            throw new RuntimeException('Could not close zip: ' . $filename);
        }
        $this->say("Created zip $filename");
    }

    private function getBuildDir()
    {
        return __DIR__ . DIRECTORY_SEPARATOR . 'build';
    }
}
