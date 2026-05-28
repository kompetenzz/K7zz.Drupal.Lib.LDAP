<?php

namespace Drupal\k7zz_ldap_lib\Drush\Commands;

use Drush\Attributes as CLI;
use Drush\Commands\AutowireTrait;
use Drush\Commands\DrushCommands;
use Drupal\k7zz_ldap_lib\Client;

/**
 * Drush-Kommandos für die K7zz LDAP Lib.
 */
final class K7zzLdapLibCommands extends DrushCommands
{
    use AutowireTrait;

    private ?Client $_client = null;

    public function __construct()
    {
        parent::__construct();
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Interne Helpers
    // ─────────────────────────────────────────────────────────────────────────

    private function connect(
        string $host,
        string $bindDn,
        string $bindPw,
        int    $port       = 389,
        string $encryption = 'none',
    ): Client {
        $this->_client = new Client(
            host:       $host,
            port:       $port,
            encryption: $encryption,
            bindDn:     $bindDn,
            bindPw:     $bindPw,
        );
        if (!$this->_client->bind()) {
            $this->output()->writeln('❌ Bind fehlgeschlagen.');
        }
        return $this->_client;
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Kommandos
    // ─────────────────────────────────────────────────────────────────────────

    /**
     * Verbindet zum LDAP und zeigt einen einfachen Test-Search.
     */
    #[CLI\Command(name: 'k7zz:ldap:connect', aliases: ['klc'])]
    #[CLI\Argument(name: 'host',    description: 'LDAP-Host (z.B. ldap.example.org)')]
    #[CLI\Argument(name: 'bind_dn', description: 'Bind-DN des Service-Accounts')]
    #[CLI\Argument(name: 'bind_pw', description: 'Passwort des Service-Accounts')]
    #[CLI\Option(name: 'port',       description: 'Port (Standard: 389)')]
    #[CLI\Option(name: 'encryption', description: 'none | ssl | tls')]
    #[CLI\Usage(name: 'k7zz:ldap:connect ldap.example.org "cn=svc,dc=example,dc=org" geheim', description: 'Verbindungstest')]
    public function connect_cmd(
        string $host,
        string $bind_dn,
        string $bind_pw,
        array  $options = ['port' => 389, 'encryption' => 'none'],
    ): void {
        $this->output()->writeln("🔧 Verbinde mit {$host}:{$options['port']} …");
        $this->connect($host, $bind_dn, $bind_pw, (int) $options['port'], $options['encryption']);
        $this->output()->writeln('✅ Verbunden und gebunden.');
    }

    /**
     * Sucht Einträge im LDAP und gibt sie aus.
     */
    #[CLI\Command(name: 'k7zz:ldap:search', aliases: ['kls'])]
    #[CLI\Argument(name: 'host',    description: 'LDAP-Host')]
    #[CLI\Argument(name: 'bind_dn', description: 'Bind-DN')]
    #[CLI\Argument(name: 'bind_pw', description: 'Passwort')]
    #[CLI\Argument(name: 'base_dn', description: 'Search Base DN')]
    #[CLI\Argument(name: 'filter',  description: 'LDAP-Filter (z.B. (objectClass=inetOrgPerson))')]
    #[CLI\Option(name: 'attrs',       description: 'Komma-separierte Attributliste (Standard: *)')]
    #[CLI\Option(name: 'port',        description: 'Port (Standard: 389)')]
    #[CLI\Option(name: 'encryption',  description: 'none | ssl | tls')]
    #[CLI\Usage(name: 'k7zz:ldap:search ldap.example.org "cn=svc,dc=ex,dc=org" geheim "dc=ex,dc=org" "(objectClass=person)" --attrs=cn,mail', description: 'LDAP-Suche')]
    public function search(
        string $host,
        string $bind_dn,
        string $bind_pw,
        string $base_dn,
        string $filter,
        array  $options = ['attrs' => '*', 'port' => 389, 'encryption' => 'none'],
    ): void {
        $client = $this->connect($host, $bind_dn, $bind_pw, (int) $options['port'], $options['encryption']);
        $attrs  = $options['attrs'] === '*' ? ['*'] : explode(',', $options['attrs']);
        $result = $client->search($base_dn, $filter, $attrs);

        if (empty($result)) {
            $this->output()->writeln('⚠️  Keine Einträge gefunden.');
            return;
        }
        foreach ($result as $entry) {
            $this->output()->writeln('DN: ' . $entry['dn']);
            foreach ($entry as $key => $vals) {
                if ($key === 'dn') continue;
                $this->output()->writeln("  {$key}: " . implode(', ', (array) $vals));
            }
            $this->output()->writeln('');
        }
    }

    /**
     * Gibt den nächsten freien Wert eines Autoincrement-Attributs aus.
     *
     * Der Präfix (z.B. "e_" bei "e_1001") wird automatisch aus dem
     * vorhandenen Maximum erkannt — keine manuelle Konfiguration nötig.
     */
    #[CLI\Command(name: 'k7zz:ldap:next-value', aliases: ['klnv'])]
    #[CLI\Argument(name: 'host',      description: 'LDAP-Host')]
    #[CLI\Argument(name: 'bind_dn',   description: 'Bind-DN')]
    #[CLI\Argument(name: 'bind_pw',   description: 'Passwort')]
    #[CLI\Argument(name: 'base_dn',   description: 'Search Base DN')]
    #[CLI\Argument(name: 'attr_name', description: 'Attributname (z.B. employeeNumber)')]
    #[CLI\Option(name: 'filter',     description: 'Zusätzlicher LDAP-Filter')]
    #[CLI\Option(name: 'port',       description: 'Port (Standard: 389)')]
    #[CLI\Option(name: 'encryption', description: 'none | ssl | tls')]
    #[CLI\Usage(name: 'k7zz:ldap:next-value ldap.example.org "cn=svc,dc=ex,dc=org" geheim "ou=users,dc=ex,dc=org" employeeNumber', description: 'Nächste freie employeeNumber (Präfix automatisch erkannt)')]
    public function nextValue(
        string $host,
        string $bind_dn,
        string $bind_pw,
        string $base_dn,
        string $attr_name,
        array  $options = ['filter' => '', 'port' => 389, 'encryption' => 'none'],
    ): void {
        $client = $this->connect($host, $bind_dn, $bind_pw, (int) $options['port'], $options['encryption']);
        $next   = $client->getNextAttributeValue($attr_name, $base_dn, $options['filter'] ?? '');
        $this->output()->writeln("✅ Nächste freie {$attr_name}: {$next}");
    }
}
