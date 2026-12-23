<?php
declare(strict_types=1);

namespace JwtJwksAuditor;

final class CryptoDer
{
    public static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    public static function base64UrlDecode(string $input): string
    {
        $remainder = strlen($input) % 4;
        if ($remainder > 0) {
            $input .= str_repeat('=', 4 - $remainder);
        }
        $decoded = base64_decode(strtr($input, '-_', '+/'), true);
        if ($decoded === false) {
            throw new \InvalidArgumentException('Invalid Base64URL encoding.');
        }
        return $decoded;
    }

    public static function derLength(int $len): string
    {
        if ($len < 0x80) {
            return chr($len);
        }
        $temp = '';
        while ($len > 0) {
            $temp = chr($len & 0xFF) . $temp;
            $len >>= 8;
        }
        return chr(0x80 | strlen($temp)) . $temp;
    }

    public static function derInteger(string $unsignedBytes): string
    {
        $trimmed = ltrim($unsignedBytes, "\x00");
        if ($trimmed === '') {
            $trimmed = "\x00";
        } elseif ((ord($trimmed[0]) & 0x80) !== 0) {
            $trimmed = "\x00" . $trimmed;
        }
        return "\x02" . self::derLength(strlen($trimmed)) . $trimmed;
    }

    public static function derSequence(string $content): string
    {
        return "\x30" . self::derLength(strlen($content)) . $content;
    }

    public static function derBitString(string $content): string
    {
        return "\x03" . self::derLength(strlen($content) + 1) . "\x00" . $content;
    }

    public static function toPem(string $der, string $label = 'PUBLIC KEY'): string
    {
        $b64 = chunk_split(base64_encode($der), 64, "\n");
        return "-----BEGIN {$label}-----\n{$b64}-----END {$label}-----\n";
    }

    public static function rsaJwkToPem(string $nB64, string $eB64): string
    {
        $n = self::base64UrlDecode($nB64);
        $e = self::base64UrlDecode($eB64);
        $rsaPublicKey = self::derSequence(self::derInteger($n) . self::derInteger($e));
        $algId = hex2bin('300d06092a864886f70d0101010500');
        $spki = self::derSequence($algId . self::derBitString($rsaPublicKey));
        return self::toPem($spki, 'PUBLIC KEY');
    }

    public static function ecJwkToPem(string $crv, string $xB64, string $yB64): string
    {
        $map = [
            'P-256' => ['len' => 32, 'oid' => hex2bin('06082a8648ce3d030107')],
            'P-384' => ['len' => 48, 'oid' => hex2bin('06052b81040022')],
        ];
        if (!isset($map[$crv])) {
            throw new \InvalidArgumentException("Unsupported EC curve: {$crv}");
        }
        $coordLen = $map[$crv]['len'];
        $x = str_pad(self::base64UrlDecode($xB64), $coordLen, "\x00", STR_PAD_LEFT);
        $y = str_pad(self::base64UrlDecode($yB64), $coordLen, "\x00", STR_PAD_LEFT);
        $ecPubOid = hex2bin('06072a8648ce3d0201');
        $algId = self::derSequence($ecPubOid . $map[$crv]['oid']);
        $point = "\x04" . substr($x, -$coordLen) . substr($y, -$coordLen);
        $spki = self::derSequence($algId . self::derBitString($point));
        return self::toPem($spki, 'PUBLIC KEY');
    }

    public static function jwsEcdsaToDer(string $rawSig, int $partLen): string
    {
        if (strlen($rawSig) !== $partLen * 2) {
            throw new \InvalidArgumentException('Invalid raw ECDSA signature length.');
        }
        $r = substr($rawSig, 0, $partLen);
        $s = substr($rawSig, $partLen, $partLen);
        return self::derSequence(self::derInteger($r) . self::derInteger($s));
    }

    public static function derEcdsaToJws(string $derSig, int $partLen): string
    {
        $offset = 0;
        if (ord($derSig[$offset++]) !== 0x30) {
            throw new \InvalidArgumentException('Invalid DER signature sequence.');
        }
        $seqLen = ord($derSig[$offset++]);
        if (($seqLen & 0x80) !== 0) {
            $numBytes = $seqLen & 0x7F;
            $offset += $numBytes;
        }
        $readInt = static function () use ($derSig, &$offset, $partLen): string {
            if (ord($derSig[$offset++]) !== 0x02) {
                throw new \InvalidArgumentException('Expected DER integer.');
            }
            $len = ord($derSig[$offset++]);
            if (($len & 0x80) !== 0) {
                $numBytes = $len & 0x7F;
                $len = 0;
                for ($i = 0; $i < $numBytes; $i++) {
                    $len = ($len << 8) | ord($derSig[$offset++]);
                }
            }
            $val = substr($derSig, $offset, $len);
            $offset += $len;
            $val = ltrim($val, "\x00");
            return str_pad($val, $partLen, "\x00", STR_PAD_LEFT);
        };
        return $readInt() . $readInt();
    }
}
