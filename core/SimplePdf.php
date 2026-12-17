<?php
declare(strict_types=1);

/**
 * Zero-Dependency Pure-PHP PDF 1.4 Report Generator
 * Produces valid downloadable PDF files for Audit Reports without external libraries.
 */
class SimplePdf
{
    /** @var array<int, string> */
    private array $pages = [];
    private string $currentContent = '';
    private float $y = 780.0;
    private int $pageNumber = 0;
    private string $title = 'Secure Activity Log - Audit Report';

    public function setTitle(string $title): void
    {
        $this->title = $title;
    }

    public function addPage(): void
    {
        if ($this->pageNumber > 0) {
            $this->pages[] = $this->currentContent;
        }
        $this->pageNumber++;
        $this->currentContent = '';
        $this->y = 790.0;

        // Dark header banner on each page
        $this->drawRect(0, 770, 595, 72, [10, 18, 38]);
        $this->addRawText(40, 812, 14, 'SECURE ACTIVITY LOG', true, [1, 1, 1]);
        $this->addRawText(40, 794, 9, 'Integrity Monitoring Through Cryptographic Hash Chaining', false, [0.58, 0.72, 0.96]);
        $this->addRawText(485, 812, 9, 'Page ' . $this->pageNumber, false, [0.8, 0.85, 0.95]);
        $this->y = 742.0;
    }

    public function addHeading(string $text): void
    {
        $this->ensureSpace(28);
        $this->y -= 6;
        $this->addRawText(40, $this->y, 12, $text, true, [0.06, 0.14, 0.32]);
        $this->drawLine(40, $this->y - 5, 555, $this->y - 5, [0.23, 0.51, 0.96]);
        $this->y -= 20;
    }

    public function addKeyValue(string $label, string $value, bool $highlightRed = false): void
    {
        $this->ensureSpace(16);
        $this->addRawText(40, $this->y, 9.5, $label . ':', true, [0.22, 0.27, 0.35]);
        $color = $highlightRed ? [0.82, 0.14, 0.14] : [0.08, 0.11, 0.18];
        foreach ($this->wrapText($value, 72) as $i => $line) {
            if ($i > 0) {
                $this->ensureSpace(14);
            }
            $this->addRawText(190, $this->y, 9.5, $line, $highlightRed, $color);
            $this->y -= 14;
        }
    }

    public function addParagraph(string $text, float $fontSize = 9.5): void
    {
        foreach ($this->wrapText($text, 92) as $line) {
            $this->ensureSpace(14);
            $this->addRawText(40, $this->y, $fontSize, $line, false, [0.15, 0.2, 0.28]);
            $this->y -= 14;
        }
    }

    public function addSpacer(float $pts = 10.0): void
    {
        $this->y -= $pts;
        if ($this->y < 60) {
            $this->addPage();
        }
    }

    public function output(): string
    {
        if ($this->pageNumber === 0) {
            $this->addPage();
        }
        $allPages = $this->pages;
        $allPages[] = $this->currentContent;

        $objects = [];
        $offsets = [];

        // Object 1: Catalog
        // Object 2: Pages
        // Object 3: Font Regular (Helvetica)
        // Object 4: Font Bold (Helvetica-Bold)
        $pageObjectIds = [];
        $nextId = 5;
        $pageSpecs = [];

        foreach ($allPages as $stream) {
            $pageId = $nextId++;
            $contentId = $nextId++;
            $pageObjectIds[] = $pageId;
            $pageSpecs[] = [
                'pageId' => $pageId,
                'contentId' => $contentId,
                'stream' => $stream,
            ];
        }

        $kidsStr = implode(' ', array_map(static fn(int $id): string => $id . ' 0 R', $pageObjectIds));

        $objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
        $objects[2] = "<< /Type /Pages /Kids [ $kidsStr ] /Count " . count($pageObjectIds) . " >>";
        $objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
        $objects[4] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>";

        foreach ($pageSpecs as $spec) {
            $pid = $spec['pageId'];
            $cid = $spec['contentId'];
            $stream = $spec['stream'];
            $objects[$pid] = "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents $cid 0 R >>";
            $objects[$cid] = "<< /Length " . strlen($stream) . " >>\nstream\n" . $stream . "\nendstream";
        }

        ksort($objects);
        $pdf = "%PDF-1.4\n";
        foreach ($objects as $id => $body) {
            $offsets[$id] = strlen($pdf);
            $pdf .= $id . " 0 obj\n" . $body . "\nendobj\n";
        }

        $xrefPos = strlen($pdf);
        $count = count($objects) + 1;
        $pdf .= "xref\n0 $count\n0000000000 65535 f \n";
        for ($i = 1; $i < $count; $i++) {
            $pdf .= sprintf("%010d 00000 n \n", $offsets[$i]);
        }

        $pdf .= "trailer\n<< /Size $count /Root 1 0 R >>\nstartxref\n$xrefPos\n%%EOF";
        return $pdf;
    }

    private function ensureSpace(float $needed): void
    {
        if (($this->y - $needed) < 55) {
            $this->addPage();
        }
    }

    /**
     * @param array{0: float|int, 1: float|int, 2: float|int} $rgb
     */
    private function addRawText(float $x, float $y, float $size, string $text, bool $bold, array $rgb): void
    {
        $font = $bold ? '/F2' : '/F1';
        $safe = $this->escapePdfText($this->toAscii($text));
        $r = $rgb[0] > 1 ? round($rgb[0] / 255, 3) : $rgb[0];
        $g = $rgb[1] > 1 ? round($rgb[1] / 255, 3) : $rgb[1];
        $b = $rgb[2] > 1 ? round($rgb[2] / 255, 3) : $rgb[2];

        $this->currentContent .= sprintf(
            "BT %.3f %.3f %.3f rg %s %.1f Tf %.2f %.2f Td (%s) Tj ET\n",
            $r,
            $g,
            $b,
            $font,
            $size,
            $x,
            $y,
            $safe
        );
    }

    /**
     * @param array{0: float|int, 1: float|int, 2: float|int} $rgb
     */
    private function drawRect(float $x, float $y, float $w, float $h, array $rgb): void
    {
        $r = $rgb[0] > 1 ? round($rgb[0] / 255, 3) : $rgb[0];
        $g = $rgb[1] > 1 ? round($rgb[1] / 255, 3) : $rgb[1];
        $b = $rgb[2] > 1 ? round($rgb[2] / 255, 3) : $rgb[2];
        $this->currentContent .= sprintf("%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f\n", $r, $g, $b, $x, $y, $w, $h);
    }

    /**
     * @param array{0: float|int, 1: float|int, 2: float|int} $rgb
     */
    private function drawLine(float $x1, float $y1, float $x2, float $y2, array $rgb): void
    {
        $r = $rgb[0] > 1 ? round($rgb[0] / 255, 3) : $rgb[0];
        $g = $rgb[1] > 1 ? round($rgb[1] / 255, 3) : $rgb[1];
        $b = $rgb[2] > 1 ? round($rgb[2] / 255, 3) : $rgb[2];
        $this->currentContent .= sprintf("%.3f %.3f %.3f RG 0.8 w %.2f %.2f m %.2f %.2f l S\n", $r, $g, $b, $x1, $y1, $x2, $y2);
    }

    private function escapePdfText(string $text): string
    {
        return str_replace(['\\', '(', ')'], ['\\\\', '\\(', '\\)'], $text);
    }

    private function toAscii(string $text): string
    {
        $converted = @iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $text);
        $clean = $converted !== false ? $converted : $text;
        return (string) preg_replace('/[^\x20-\x7E]/', '?', $clean);
    }

    /**
     * @return array<int, string>
     */
    private function wrapText(string $text, int $maxChars): array
    {
        $text = str_replace(["\r\n", "\r"], "\n", $text);
        $lines = [];
        foreach (explode("\n", $text) as $paragraph) {
            $wrapped = wordwrap($paragraph, $maxChars, "\n", true);
            foreach (explode("\n", $wrapped) as $line) {
                $lines[] = $line;
            }
        }
        return $lines;
    }
}
