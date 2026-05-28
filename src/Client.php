<?php

namespace Drupal\k7zz_ldap_lib;

use Symfony\Component\Ldap\Ldap;
use Symfony\Component\Ldap\Exception\ConnectionException;
use Symfony\Component\Ldap\Exception\LdapException;
use Symfony\Component\Ldap\Exception\NotBoundException;

/**
 * Generic LDAP client for reading directory data.
 *
 * Wraps symfony/ldap (ext_ldap adapter) with Service-Account bind.
 * All write operations are intentionally omitted — this lib is read-only.
 */
class Client
{
    public const ERR_CONNECTION   = -1;
    public const ERR_BIND         = -2;
    public const ERR_QUERY        = -3;
    public const ERR_NOT_BOUND    = -4;

    protected Ldap $ldap;
    protected bool $bound = false;

    /**
     * @param string $host       LDAP host (z.B. ldap.example.org)
     * @param int    $port       Port (389 für LDAP, 636 für LDAPS)
     * @param string $encryption 'none' | 'ssl' | 'tls'
     * @param string $bindDn     Service-Account DN (z.B. cn=svc,dc=example,dc=org)
     * @param string $bindPw     Passwort des Service-Accounts
     * @param int    $version    LDAP-Protokollversion (Standard: 3)
     */
    public function __construct(
        protected string $host,
        protected int    $port       = 389,
        protected string $encryption = 'none',
        protected string $bindDn     = '',
        protected string $bindPw     = '',
        protected int    $version    = 3,
    ) {
        $this->ldap = Ldap::create('ext_ldap', [
            'host'       => $host,
            'port'       => $port,
            'encryption' => $encryption,
            'options'    => [
                'protocol_version' => $version,
                'referrals'        => false,
            ],
        ]);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Verbindung
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Bindet den Service-Account. Wird bei Bedarf automatisch aufgerufen.
     *
     * @return bool  true bei Erfolg
     */
    public function bind(): bool
    {
        if ($this->bound) {
            return true;
        }
        try {
            $this->ldap->bind($this->bindDn, $this->bindPw);
            $this->bound = true;
            \Drupal::logger('k7zz_ldap_lib')
                ->notice('LDAP bind successful for {dn}.', ['dn' => $this->bindDn]);
            return true;
        } catch (ConnectionException $e) {
            \Drupal::logger('k7zz_ldap_lib')
                ->error('LDAP connection failed ({host}:{port}): {msg}', [
                    'host' => $this->host,
                    'port' => $this->port,
                    'msg'  => $e->getMessage(),
                ]);
            return false;
        } catch (LdapException $e) {
            \Drupal::logger('k7zz_ldap_lib')
                ->error('LDAP bind failed for {dn}: {msg}', [
                    'dn'  => $this->bindDn,
                    'msg' => $e->getMessage(),
                ]);
            return false;
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Generische Abfragen
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Sucht Einträge im LDAP und gibt sie als Array zurück.
     *
     * @param string   $baseDn   Search base DN
     * @param string   $filter   LDAP-Filter (z.B. '(objectClass=inetOrgPerson)')
     * @param string[] $attrs    Welche Attribute zurückgegeben werden sollen
     * @param string   $scope    'sub' | 'one' | 'base'
     *
     * @return array<int, array<string, mixed>>  Array von Einträgen, jeder als
     *         ['dn' => '...', 'attr1' => [...], 'attr2' => [...]]
     */
    public function search(
        string $baseDn,
        string $filter,
        array  $attrs  = ['*'],
        string $scope  = 'sub',
    ): array {
        if (!$this->bind()) {
            return [];
        }

        try {
            $query   = $this->ldap->query($baseDn, $filter, [
                'filter' => $attrs,
                'scope'  => $scope,
            ]);
            $entries = $query->execute();

            $result = [];
            foreach ($entries as $entry) {
                $row = ['dn' => $entry->getDn()];
                foreach ($attrs as $attr) {
                    if ($attr === '*') {
                        // Alle Attribute holen
                        foreach ($entry->getAttributes() as $name => $vals) {
                            $row[$name] = $vals;
                        }
                    } else {
                        $row[$attr] = $entry->getAttribute($attr) ?? [];
                    }
                }
                $result[] = $row;
            }
            return $result;

        } catch (NotBoundException $e) {
            \Drupal::logger('k7zz_ldap_lib')
                ->error('LDAP not bound when querying {base}: {msg}', [
                    'base' => $baseDn,
                    'msg'  => $e->getMessage(),
                ]);
            return [];
        } catch (LdapException $e) {
            \Drupal::logger('k7zz_ldap_lib')
                ->error('LDAP query error on {base} filter={filter}: {msg}', [
                    'base'   => $baseDn,
                    'filter' => $filter,
                    'msg'    => $e->getMessage(),
                ]);
            return [];
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Autoincrement-Hilfsmethode
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Liest alle Werte von $attrName aus dem LDAP und gibt den nächsten freien
     * Wert zurück — Präfix wird automatisch aus dem vorhandenen Maximum erkannt.
     *
     * Funktionsweise:
     *   1. Alle Werte des Attributs lesen.
     *   2. Jeden Wert per Regex in (nicht-numerischer Präfix) + (numerisches Suffix) zerlegen.
     *      Beispiele: "e_1045" → prefix="e_", num=1045
     *                 "k_2123" → prefix="k_", num=2123
     *                 "1001"   → prefix="",   num=1001
     *   3. Den Eintrag mit dem höchsten numerischen Suffix merken (inklusive seines Präfixes).
     *   4. Präfix beibehalten, Zahl um 1 erhöhen → zurückgeben.
     *
     * Gibt "1" zurück wenn noch kein Wert existiert (kein Präfix, Startwert 1).
     *
     * @param string $attrName  LDAP-Attributname (z.B. 'employeeNumber')
     * @param string $baseDn    Search base DN
     * @param string $filter    LDAP-Filter (leer = automatisch "({attrName}=*)")
     *
     * @return string  Nächster freier Wert, z.B. "e_1046", "k_2124" oder "1002"
     */
    public function getNextAttributeValue(
        string $attrName,
        string $baseDn,
        string $filter = '',
    ): string {
        if ($filter === '') {
            $filter = "({$attrName}=*)";
        }

        \Drupal::logger('k7zz_ldap_lib')
            ->notice('Determining next value for LDAP attribute {attr} in {base}.', [
                'attr' => $attrName,
                'base' => $baseDn,
            ]);

        $entries = $this->search($baseDn, $filter, [$attrName]);

        $maxNum    = 0;
        $maxPrefix = '';

        foreach ($entries as $entry) {
            foreach ($entry[$attrName] ?? [] as $val) {
                // Präfix + numerisches Suffix trennen
                // "e_1045" → $m[1]="e_", $m[2]="1045"
                // "1001"   → $m[1]="",   $m[2]="1001"
                if (!preg_match('/^(.*?)(\d+)$/', (string) $val, $m)) {
                    continue; // kein numerischer Teil → überspringen
                }
                $valNum = (int) $m[2];
                if ($valNum > $maxNum) {
                    $maxNum    = $valNum;
                    $maxPrefix = $m[1]; // Präfix des bisherigen Maximums merken
                }
            }
        }

        $next = $maxPrefix . ($maxNum + 1);
        \Drupal::logger('k7zz_ldap_lib')
            ->notice('Next {attr} = "{next}" (detected prefix: "{pfx}", previous max: {max}).', [
                'attr' => $attrName,
                'next' => $next,
                'pfx'  => $maxPrefix,
                'max'  => $maxNum,
            ]);

        return $next;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Convenience-Getter
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Gibt einen einzelnen Eintrag anhand seines DN zurück oder null.
     */
    public function getEntry(string $dn, array $attrs = ['*']): ?array
    {
        $results = $this->search($dn, '(objectClass=*)', $attrs, 'base');
        return $results[0] ?? null;
    }

    /**
     * Gibt den ersten Wert eines Attributs aus dem ersten Treffer zurück.
     */
    public function getSingleValue(
        string $baseDn,
        string $filter,
        string $attrName,
    ): ?string {
        $results = $this->search($baseDn, $filter, [$attrName]);
        return $results[0][$attrName][0] ?? null;
    }
}
