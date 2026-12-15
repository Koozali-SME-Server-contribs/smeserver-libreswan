package SrvMngr::Controller::Libreswan;
#-----------------------------------------------------------------------------
# heading       : VPN
# description   : Libreswan IPsec
# navigation    : 6500 400
#
# name : libreswan,          method : get,  url : /libreswan,            ctlact : libreswan#main
# name : libreswand,         method : post, url : /libreswan,            ctlact : libreswan#do_display
# name : libreswanconf,      method : get,  url : /libreswan/config,     ctlact : libreswan#do_display
# name : libreswanconfsub,   method : post, url : /libreswan/config,     ctlact : libreswan#do_action
# name : libreswanlink,      method : get,  url : /libreswan/link,       ctlact : libreswan#do_display
# name : libreswanlinksub,   method : post, url : /libreswan/link,       ctlact : libreswan#do_action
# name : libreswankeys,      method : get,  url : /libreswan/keys,       ctlact : libreswan#do_display
# name : libreswankeyssub,   method : post, url : /libreswan/keys,       ctlact : libreswan#do_action
# name : libreswanp12,       method : get,  url : /libreswan/p12,        ctlact : libreswan#do_p12
# name : libreswanrem,       method : get,  url : /libreswan/remove,     ctlact : libreswan#do_display
# name : libreswanremsub,    method : post, url : /libreswan/remove,     ctlact : libreswan#do_action
# name : libreswanrel,       method : get,  url : /libreswan/reload,     ctlact : libreswan#do_display
# name : libreswanrelsub,    method : post, url : /libreswan/reload,     ctlact : libreswan#do_action
#
# routes : end
#-----------------------------------------------------------------------------
# SM2 panel for the smeserver-libreswan contrib.
#
# Databases:
#   configuration db, key 'ipsec'         : service wide settings
#   ipsec_connections db, type 'ipsec'    : one record per tunnel
#     (the L2TPD-PSK record owned by xl2tpd is never shown nor touched)
#
# Events:
#   smeserver-libreswan-update [connname] : re-expand /etc/ipsec.conf,
#     /etc/ipsec.secrets, /etc/ipsec.d/* and restart the ipsec service
#     (wired by createlinks)
#
# Authentication material:
#   PSK   : passwd property, rendered in /etc/ipsec.d/ipsec.secrets
#   RSA   : leftrsasig / rightrsasig properties (public keys, pasted or
#           generated with /usr/sbin/ipsec rsasigkey)
#   X.509 : PKCS#12 (.p12) bundle uploaded by the admin, stored as
#           /etc/ipsec.d/private/<conn>.p12 (0600) and downloadable back
#           from this panel; leftcert holds the certificate nickname
#-----------------------------------------------------------------------------

use strict;
use warnings;
use Mojo::Base 'Mojolicious::Controller';
use Mojo::ByteStream;
use Locale::gettext;
use SrvMngr::I18N;
use SrvMngr qw(theme_list init_session);
use esmith::ConfigDB::UTF8;
use esmith::NetworksDB::UTF8;
use esmith::util;
use Net::IP;

my $cdb;
my $idb;
my $ndb;

our $p12dir = '/etc/ipsec.d/private';

our $event = 'smeserver-libreswan-update';

#=============================================================
# main : list page
#=============================================================
sub main {
    my $c         = shift;
    $c->app->log->info($c->log_req);
    my %lw_datas  = ();
    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    $idb = esmith::ConfigDB::UTF8->open('ipsec_connections')
        || esmith::ConfigDB::UTF8->create('ipsec_connections');
    $ndb = esmith::NetworksDB::UTF8->open_ro();
    my $title     = $c->l('lw_FORM_TITLE');
    $lw_datas{'trt'}      = 'LST';
    $lw_datas{'service'}  = get_service_datas($c);
    $lw_datas{'links'}    = get_link_rows($c);
    $c->stash(title => $title, lw_datas => \%lw_datas);
    $c->render(template => 'libreswan');
} ## end sub main

#=============================================================
# do_display : render a sub page chosen by trt
#=============================================================
sub do_display {
    my $c         = shift;
    $c->app->log->info($c->log_req);
    my $trt       = $c->flash('trt') || $c->param('trt') || 'LST';

    return $c->main if $trt eq 'LST';

    my %lw_datas  = ();
    my $title     = $c->l('lw_FORM_TITLE');
    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    $idb = esmith::ConfigDB::UTF8->open('ipsec_connections')
        || esmith::ConfigDB::UTF8->create('ipsec_connections');
    $ndb = esmith::NetworksDB::UTF8->open_ro();
    $lw_datas{'trt'} = $trt;

    if ($trt eq 'CFG') {
        $lw_datas{'service'}       = get_service_datas($c);
        $lw_datas{'security_opts'} = get_security_options($c);
    } ## end if ($trt eq 'CFG')

    if ($trt eq 'NCF') {
        $lw_datas{'action'}        = $c->param('action')      || 'create';
        $lw_datas{'conn_name'}     = $c->param('conn_name')   || '';
        $lw_datas{'security_opts'} = get_security_options($c);
        $lw_datas{'ikever_opts'}   = get_ikever_options($c);
        $lw_datas{'auto_opts'}     = get_auto_options($c);
        $lw_datas{'iptype_opts'}   = get_iptype_options($c);
        $lw_datas{'service_forceencaps'} = $cdb->get_prop('ipsec', 'forceencaps') || 'no';

        if (($lw_datas{'action'} eq 'modify') && $lw_datas{'conn_name'}) {
            my $rec = $idb->get($lw_datas{'conn_name'});
            if ($rec) {
                $lw_datas{'comment'}     = $rec->prop('Comment')     || '';
                $lw_datas{'status'}      = $rec->prop('status')      || 'disabled';
                $lw_datas{'security'}    = $rec->prop('security')    || 'secret';
                $lw_datas{'ipsecversion'} = $rec->prop('ipsecversion')
                    || $cdb->get_prop('ipsec', 'ipsecversion') || 'ikev2';
                $lw_datas{'auto'}        = $rec->prop('auto')
                    || $cdb->get_prop('ipsec', 'auto') || 'start';
                $lw_datas{'iptype'}      = $rec->prop('iptype')      || 'static';
                $lw_datas{'right'}       = $rec->prop('right')       || '';
                $lw_datas{'rightsubnet'} = $rec->prop('rightsubnet') || '';
                $lw_datas{'leftid'}      = $rec->prop('leftid')      || '';
                $lw_datas{'rightid'}     = $rec->prop('rightid')     || '';
                $lw_datas{'pfs'}         = $rec->prop('pfs')         || 'yes';
                $lw_datas{'reauth'}      = $rec->prop('reauth')      || '';
                $lw_datas{'forceencaps'} = $rec->prop('forceencaps') || '';
            } ## end if ($rec)
        } ## end if (($lw_datas{'action'} eq 'modify') && $lw_datas{'conn_name'})
        else {
            $lw_datas{'comment'}      = '';
            $lw_datas{'status'}       = 'enabled';
            $lw_datas{'security'}     = 'secret';
            $lw_datas{'ipsecversion'} = $cdb->get_prop('ipsec', 'ipsecversion') || 'ikev2';
            $lw_datas{'auto'}         = $cdb->get_prop('ipsec', 'auto') || 'start';
            $lw_datas{'iptype'}       = 'static';
            $lw_datas{'right'}        = '';
            $lw_datas{'rightsubnet'}  = '';
            $lw_datas{'leftid'}       = '';
            $lw_datas{'rightid'}      = '';
            $lw_datas{'pfs'}          = 'yes';
            $lw_datas{'reauth'}       = '';
            $lw_datas{'forceencaps'}  = '';
        } ## end else [ if (($lw_datas{'action'} eq 'modify') && $lw_datas{'conn_name'})]
    } ## end if ($trt eq 'NCF')

    if ($trt eq 'KEY') {
        $lw_datas{'conn_name'} = $c->flash('conn_name') || $c->param('conn_name') || '';
        my $rec = $idb->get($lw_datas{'conn_name'});
        $lw_datas{'security'}   = ($rec && $rec->prop('security'))   || 'secret';
        $lw_datas{'passwd'}     = ($rec && $rec->prop('passwd'))     || '';
        $lw_datas{'leftrsasig'} = ($rec && $rec->prop('leftrsasig')) || '';
        $lw_datas{'rightrsasig'} = ($rec && $rec->prop('rightrsasig')) || '';
        $lw_datas{'leftcert'}   = ($rec && $rec->prop('leftcert'))   || '';
        $lw_datas{'rightcert'}  = ($rec && $rec->prop('rightcert'))  || '';
        $lw_datas{'has_p12'}    = (-f "$p12dir/$lw_datas{'conn_name'}.p12") ? 1 : 0;
        # a freshly generated key lands here through the genrsa checkbox
        $lw_datas{'generated'}  = $c->flash('generated') || '';
    } ## end if ($trt eq 'KEY')

    if ($trt eq 'REM') {
        $lw_datas{'conn_name'} = $c->param('conn_name') || '';
        my $rec = $idb->get($lw_datas{'conn_name'});
        $lw_datas{'comment'} = ($rec && $rec->prop('Comment')) || '';
    } ## end if ($trt eq 'REM')

    if ($trt eq 'RLD') {
        $lw_datas{'conn_name'} = $c->param('conn_name') || '';
    } ## end if ($trt eq 'RLD')

    $c->stash(title => $title, lw_datas => \%lw_datas);
    $c->render(template => 'libreswan');
} ## end sub do_display

#    return a localized string with literal newlines turned into <br>,
#    safe for raw output in templates (lexicon strings are plain text)
sub lw_txt {
    my ($c, $txt) = @_;
    $txt //= '';
    $txt =~ s/\\n/<br>/g;
    $txt =~ s/\n/<br>/g;
    return Mojo::ByteStream->new($txt);
} ## end sub lw_txt

#=============================================================
# do_action : POST mutations
#=============================================================
sub do_action {
    my $c         = shift;
    $c->app->log->info($c->log_req);
    my $trt       = ($c->param('trt') || '');
    my %lw_datas  = ();
    my $title     = $c->l('lw_FORM_TITLE');
    $lw_datas{'trt'} = 'LST';
    my $result = '';
    my $res    = '';
    $cdb = esmith::ConfigDB::UTF8->open() || die "Couldn't open config DB\n";
    $idb = esmith::ConfigDB::UTF8->open('ipsec_connections')
        || esmith::ConfigDB::UTF8->create('ipsec_connections');
    $ndb = esmith::NetworksDB::UTF8->open_ro();

    if ($trt eq 'CFG') {
        if ($c->param('cancel')) {
            $c->flash(error => $c->l('lw_CANCELED'));
            return $c->redirect_to('/libreswan');
        } ## end if ($c->param('cancel'))
        $res = write_service($c);
        $result .= $res unless $res eq 'OK';
        if (!$result) {
            $result = $c->l('SUCCESS');
        }
    } ## end if ($trt eq 'CFG')

    if ($trt eq 'NCF') {
        if ($c->param('cancel')) {
            $c->flash(error => $c->l('lw_CANCELED'));
            return $c->redirect_to('/libreswan');
        } ## end if ($c->param('cancel'))
        $res = write_db_link($c);
        $result .= $res unless $res eq 'OK';
        if (!$result) {
            $result = $c->l('SUCCESS');
        }
    } ## end if ($trt eq 'NCF')

    if ($trt eq 'KEY') {
        if ($c->param('cancel')) {
            $c->flash(error => $c->l('lw_CANCELED'));
            return $c->redirect_to('/libreswan');
        } ## end if ($c->param('cancel'))
        # rsasig connections: a checked box asks for a fresh key pair,
        # generated in the NSS database; the public key comes back
        # prefilled on the keys page for review before saving
        if ($c->param('genrsa')) {
            my $conn = $c->param('conn_name') || '';
            my $key  = gen_rsakey($c);
            if ($key) {
                $c->flash(generated => $key);
            } ## end if ($key)
            else {
                $c->flash(error => $c->l('lw_KEYGEN_FAILED'));
            } ## end else [ if ($key) ]
            $c->flash(trt => 'KEY');
            $c->flash(conn_name => $conn);
            return $c->redirect_to('/libreswan/keys');
        } ## end if ($c->param('genrsa'))
        $res = write_keys($c);
        $result .= $res unless $res eq 'OK';
        if (!$result) {
            $result = $c->l('SUCCESS');
        }
    } ## end if ($trt eq 'KEY')

    if ($trt eq 'REM') {
        if ($c->param('cancel')) {
            $c->flash(error => $c->l('lw_CANCELED'));
            return $c->redirect_to('/libreswan');
        } ## end if ($c->param('cancel'))
        $res = remove_link($c);
        $result .= $res unless $res eq 'OK';
        if (!$result) {
            $result = $c->l('SUCCESS');
        }
    } ## end if ($trt eq 'REM')

    if ($trt eq 'RLD') {
        if ($c->param('cancel')) {
            $c->flash(error => $c->l('lw_CANCELED'));
            return $c->redirect_to('/libreswan');
        } ## end if ($c->param('cancel'))
        $res = reload_link($c);
        $result .= $res unless $res eq 'OK';
        if (!$result) {
            $result = $c->l('lw_SUCCESS_RELOAD') . ' ' . ($c->param('conn_name') || '');
        }
    } ## end if ($trt eq 'RLD')

    if ($res ne 'OK') {
        $c->stash(error => $result);
        return $c->do_display;
    } ## end if ($res ne 'OK')

    my $message = "'Libreswan' update ($trt) DONE";
    $c->app->log->info($message);
    $c->flash(success => $result);

    # after a link creation or modification, land on the keys page:
    # main => link => keys => main
    if ($trt eq 'NCF') {
        $c->flash(conn_name => $c->param('conn_name'));
        $c->flash(trt => 'KEY');
        $c->redirect_to('/libreswan/keys');
    } ## end if ($trt eq 'NCF')
    else {
        $c->redirect_to('/libreswan');
    }
} ## end sub do_action

#=============================================================
# do_p12 : stream back the stored .p12 of a connection
#=============================================================
sub do_p12 {
    my $c     = shift;
    $c->app->log->info($c->log_req);
    my $conn  = $c->param('conn_name') || '';
    my $valid = validate_conn_name($c, $conn);
    my $file  = "$p12dir/$conn.p12";

    if (($valid ne 'OK') || !$conn || !-f $file) {
        $c->flash(error => $c->l('lw_NO_P12'));
        return $c->redirect_to('/libreswan');
    } ## end if (($valid ne 'OK') || !$conn || !-f $file)
    $c->res->headers->content_type('application/x-pkcs12');
    $c->res->headers->content_disposition(
        "attachment; filename=\"$conn.p12\"");
    $c->render(data => read_file($file));
} ## end sub do_p12

#=============================================================
# service page
#=============================================================

#    read the service wide settings from the 'ipsec' record
sub get_service_datas {
    my ($c)        = @_;
    my $rec        = $cdb->get('ipsec');
    my %service    = ();
    # systemctl answers 'active', 'inactive', 'failed' or 'unknown':
    # compare the whole word, 'active' alone would match 'inactive'
    my $running    = `/usr/bin/systemctl is-active ipsec 2>/dev/null`;
    chomp $running;
    $service{'running'}    = ($running eq 'active') ? 1 : 0;
    $service{'status'}     = ($rec && $rec->prop('status'))     || 'disabled';
    $service{'debug'}      = ($rec && $rec->prop('debug'))      || 'none';
    $service{'keepalive'}  = ($rec && $rec->prop('keepalive'))  || '';
    $service{'dnssec'}     = ($rec && $rec->prop('dnssec'))     || 'no';
    # fallbacks mirror the defaults baked in the templates, so the page
    # shows the values actually in effect when a prop is not stored
    $service{'forceencaps'} = ($rec && $rec->prop('forceencaps')) || 'no';
    $service{'auto'}       = ($rec && $rec->prop('auto'))             || 'start';
    $service{'connectiontype'} = ($rec && $rec->prop('connectiontype')) || 'tunnel';
    $service{'dpdaction'}  = ($rec && $rec->prop('dpdaction'))   || 'restart';
    $service{'dpddelay'}   = ($rec && $rec->prop('dpddelay'))    || '0';
    $service{'dpdtimeout'} = ($rec && $rec->prop('dpdtimeout'))  || '30';
    $service{'ikelifetime'} = ($rec && $rec->prop('ikelifetime')) || '8h';
    $service{'salifetime'}  = ($rec && $rec->prop('salifetime'))  || '8h';
    $service{'left'}       = ($rec && $rec->prop('left'))        || '%defaultroute';
    $service{'pfs'}        = ($rec && $rec->prop('pfs'))         || 'yes';
    $service{'security'}   = ($rec && $rec->prop('security'))    || 'secret';
    return \%service;
} ## end sub get_service_datas

#    validate and store the service wide settings, raise the update event
sub write_service {
    my ($c)      = @_;
    my $status   = $c->param('service_status') || 'disabled';
    my $debug    = $c->param('debug')  || 'none';
    my $keepalive = $c->param('keepalive') || '';
    my $dnssec   = $c->param('dnssec') || 'no';
    my $forceencaps = $c->param('forceencaps') || 'auto';
    my $auto     = $c->param('auto') || 'start';
    my $connectiontype = $c->param('connectiontype') || 'tunnel';
    my $dpdaction = $c->param('dpdaction') || 'restart';
    my $dpddelay = $c->param('dpddelay') || '30';
    my $dpdtimeout = $c->param('dpdtimeout') || '10';
    my $ikelifetime = $c->param('ikelifetime') || '3600s';
    my $salifetime = $c->param('salifetime') || '28800s';
    my $left     = $c->param('left') || '%defaultroute';
    my $pfs      = $c->param('pfs') || 'yes';
    my $security = $c->param('security') || 'secret';

    return $c->l('lw_INVALID_STATUS') unless ($status eq 'enabled' || $status eq 'disabled');
    return $c->l('lw_INVALID_DEBUG') unless ($debug =~ /^[a-zA-Z0-9\-\,\+]*$/);
    return $c->l('lw_INVALID_KEEPALIVE') unless ($keepalive eq '' || $keepalive =~ /^\d+$/);
    return $c->l('lw_INVALID_DNSSEC') unless ($dnssec eq 'yes' || $dnssec eq 'no');
    return $c->l('lw_INVALID_FORCEENCAPS')
        unless ($forceencaps eq 'auto' || $forceencaps eq 'no' || $forceencaps eq 'yes');
    return $c->l('lw_INVALID_AUTO')
        unless ($auto eq 'add' || $auto eq 'route' || $auto eq 'start' || $auto eq 'ondemand');
    return $c->l('lw_INVALID_CONNECTIONTYPE')
        unless ($connectiontype eq 'tunnel' || $connectiontype eq 'transport');
    return $c->l('lw_INVALID_DPDACTION')
        unless ($dpdaction eq 'clear' || $dpdaction eq 'hold' || $dpdaction eq 'restart');
    return $c->l('lw_INVALID_DPDTIME') unless ($dpddelay =~ /^\d+$/ && $dpdtimeout =~ /^\d+$/);
    return $c->l('lw_INVALID_LIFETIME')
        unless ($ikelifetime =~ /^\d+[smhd]?$/ && $salifetime =~ /^\d+[smhd]?$/);
    return $c->l('lw_INVALID_PFS') unless ($pfs eq 'yes' || $pfs eq 'no');
    return $c->l('lw_INVALID_SECURITY')
        unless ($security eq 'secret' || $security eq 'rsasig' || $security eq 'certs');
    return $c->l('lw_NOT_A_VALID_HOSTNAME_OR_IP')
        unless ($left eq '%defaultroute' || $left eq '%any'
            || is_hostname_or_ip($c, $left) eq 'OK');

    $cdb->get('ipsec') || $cdb->new_record('ipsec', { type => 'service' });
    # status always written: the templates enable or disable ipsec on it
    $cdb->set_prop('ipsec', 'status', $status);
    # the other props only when they differ from the defaults baked in
    # the templates, so a future default change still applies here
    set_or_default('debug',          $debug,         'none');
    set_or_default('keepalive',      $keepalive,     '');
    set_or_default('dnssec',         $dnssec,        'no');
    set_or_default('forceencaps',    $forceencaps,   'no');
    set_or_default('auto',           $auto,          'start');
    set_or_default('connectiontype', $connectiontype, 'tunnel');
    set_or_default('dpdaction',      $dpdaction,     'restart');
    set_or_default('dpddelay',       $dpddelay,      '0');
    set_or_default('dpdtimeout',     $dpdtimeout,    '30');
    set_or_default('ikelifetime',    $ikelifetime,   '8h');
    set_or_default('salifetime',     $salifetime,    '8h');
    set_or_default('left',           $left,          '%defaultroute');
    set_or_default('pfs',            $pfs,           'yes');
    set_or_default('security',       $security,      'secret');

    return signal_update($c, 'ipsec');
} ## end sub write_service

#=============================================================
# links
#=============================================================

#    return the rows of the links table
sub get_link_rows {
    my ($c)   = @_;
    my @rows;

    foreach my $conn ($idb->get_all_by_prop(type => 'ipsec')) {
        my $key      = $conn->key;
        my $status   = $conn->prop('status') || 'disabled';
        my $security = $conn->prop('security') || 'secret';
        my %row      = (
            key      => $key,
            status   => ($status eq 'enabled' ? $c->l('ENABLED') : $c->l('DISABLED')),
            security => $security,
            right    => $conn->prop('right') || '%any',
            rightsubnet => $conn->prop('rightsubnet') || '-',
            ipsecversion => $conn->prop('ipsecversion')
                || $cdb->get_prop('ipsec', 'ipsecversion') || 'ikev2',
        );

        if ($status eq 'enabled') {
            # pluto knows the real state of the tunnel
            $row{link} = whack_link_state($key);
        } ## end if ($status eq 'enabled')
        else {
            $row{link} = '';
        }
        push @rows, \%row;
    } ## end foreach my $conn ($idb->get_all_by_prop...)
    return \@rows;
} ## end sub get_link_rows

#    ask pluto for the state of one connection
#    --trafficstatus only lists connections with an established IPsec SA
#    --status is parsed as a fallback: instance names are "key" or
#    "key/NxM", and an established SA shows 'erouted' / 'INSTALLED' /
#    'SA established' ('unrouted' must not match 'erouted')
sub whack_link_state {
    my ($key) = @_;
    my $quoted = "\Q$key\E";

    my $out = `/usr/sbin/ipsec whack --trafficstatus 2>/dev/null`;
    foreach my $line (split(/\n/, $out)) {
        return 'up' if $line =~ /"$quoted(?:\/\d+x\d+)?"/;
    } ## end foreach my $line (split(/\n/...))

    $out = `/usr/sbin/ipsec whack --status 2>/dev/null`;
    foreach my $line (split(/\n/, $out)) {
        next unless $line =~ /"$quoted(?:\/\d+x\d+)?"/;
        next if $line =~ /unrouted|not erouted/;
        return 'up' if $line =~ /erouted|INSTALLED|SA established/;
    } ## end foreach my $line (split(/\n/...))
    return 'down';
} ## end sub whack_link_state

#    validate and store a connection record
sub write_db_link {
    my ($c)      = @_;
    my $conn     = $c->param('conn_name') || '';
    my $action   = $c->param('action') || 'create';
    my $security = $c->param('security') || 'secret';

    my $res = validate_link_form($c, $security);
    return $res unless $res eq 'OK';

    if ($action ne 'modify') {
        return $c->l('lw_CONF_CONFLICT') if $idb->get($conn);
        return $c->l('lw_L2TPD_RESERVED') if $conn eq 'L2TPD-PSK';

        $res = validate_conn_name($c, $conn);
        return $res unless $res eq 'OK';
    } ## end if ($action ne 'modify')

    my $forceencaps = $c->param('forceencaps') || '';
    return $c->l('lw_INVALID_FORCEENCAPS')
        unless ($forceencaps eq '' || $forceencaps eq 'auto'
            || $forceencaps eq 'no' || $forceencaps eq 'yes');

    my $rightsubnet = $c->param('rightsubnet') || '';
    $idb->new_record($conn, { type => 'ipsec' });
    my $rec = $idb->get($conn);
    $rec->set_prop('Comment', $c->param('comment'));
    # store a prop only when it differs from the default baked in the
    # templates (see set_or_default_prop), so unused values do not pile
    # up in the db and a future default change still applies here
    set_or_default_prop($rec, 'status',       $c->param('link_status'), 'disabled');
    set_or_default_prop($rec, 'security',     $security,                'secret');
    set_or_default_prop($rec, 'ipsecversion', $c->param('ipsecversion'), 'ikev2');
    set_or_default_prop($rec, 'auto',         $c->param('auto'),        'start');
    set_or_default_prop($rec, 'iptype',       $c->param('iptype'),      'static');
    set_or_default_prop($rec, 'right',        $c->param('right'),       '%any');
    set_or_default_prop($rec, 'rightsubnet',  $rightsubnet,             undef);
    set_or_default_prop($rec, 'pfs',          $c->param('pfs'),         'yes');
    set_or_default_prop($rec, 'reauth',       ($c->param('reauth') eq 'yes' ? 'yes' : ''), undef);
    set_or_delete($conn, 'forceencaps',   $forceencaps);

    # IDs matter for PSK and certificates
    if ($security eq 'secret' || $security eq 'certs') {
        set_or_delete($conn, 'leftid',  $c->param('leftid'));
        set_or_delete($conn, 'rightid', $c->param('rightid'));
    } ## end if ($security eq 'secret' || $security eq 'certs')

    return signal_update($c, $conn);
} ## end sub write_db_link

#    set a property, or delete it when empty
sub set_or_delete {
    my ($conn, $prop, $value) = @_;
    my $rec = $idb->get($conn) or return;
    if (defined $value && $value ne '') {
        $rec->set_prop($prop, $value);
    } ## end if (defined $value && $value ne '')
    else {
        $rec->delete_prop($prop);
    }
    return;
} ## end sub set_or_delete

#    write the settings to the configuration database and raise the update event
#    store a property unless it matches the default baked in the
#    templates, in which case remove it: a future version changing the
#    default then applies to this server, while the admin can still
#    force an explicit value at any time
sub set_or_default {
    my ($prop, $value, $default) = @_;
    my $rec = $cdb->get('ipsec') or return;
    if ((defined $value) && ($value ne '') && (!defined $default || $value ne $default)) {
        $rec->set_prop($prop, $value);
    } ## end if ((defined $value) && ($value ne '') && (!defined $default || ...))
    else {
        $rec->delete_prop($prop);
    } ## end else [ if ((defined $value) && ($value ne '') && (!defined $default || ...)) ]
    return;
} ## end sub set_or_default

#    same rule for a connection record of the ipsec_connections db
sub set_or_default_prop {
    my ($rec, $prop, $value, $default) = @_;
    return unless $rec;
    if ((defined $value) && ($value ne '') && (!defined $default || $value ne $default)) {
        $rec->set_prop($prop, $value);
    } ## end if ((defined $value) && ($value ne '') && (!defined $default || ...))
    else {
        $rec->delete_prop($prop);
    } ## end else [ if ((defined $value) && ($value ne '') && (!defined $default || ...)) ]
    return;
} ## end sub set_or_default_prop

#    validate the connection form entries
sub validate_link_form {
    my ($c, $security) = @_;
    my $res;

    $res = is_valid_subnet_or_empty($c, $c->param('rightsubnet'));
    return $res unless $res eq 'OK';

    # a static host to a dynamic client uses %any, others need a peer
    unless ($c->param('iptype') eq 'stattodyn') {
        $res = is_hostname_or_ip($c, $c->param('right'));
        return $res unless $res eq 'OK';
    } ## end unless ($c->param('iptype') eq 'stattodyn')

    return 'OK';
} ## end sub validate_link_form

#    remove a connection record and its .p12, raise the update event
sub remove_link {
    my ($c)    = @_;
    my $conn   = $c->param('conn_name') || '';
    my $rec    = $idb->get($conn);
    return $c->l('lw_ERROR_OCCURED') unless $rec;
    $rec->delete();

    if ($conn =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]*)$/) {
        my $p12 = "$p12dir/$1.p12";
        unlink $p12 if -f $p12;
    } ## end if ($conn =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]*)$/)

    return signal_update($c, $conn);
} ## end sub remove_link

#    regenerate one link (re-expand + reload pluto)
sub reload_link {
    my ($c)    = @_;
    my $conn   = $c->param('conn_name') || '';
    return $c->l('lw_ERROR_OCCURED') unless $idb->get($conn);
    return signal_update($c, $conn);
} ## end sub reload_link

#=============================================================
# authentication material (PSK / RSA / X.509)
#=============================================================

#    store the authentication material of a connection
sub write_keys {
    my ($c)     = @_;
    my $conn    = $c->param('conn_name') || '';
    my $rec     = $idb->get($conn);
    return $c->l('lw_ERROR_OCCURED') unless $rec;
    my $security = $rec->prop('security') || 'secret';

    if ($security eq 'secret') {
        my $passwd = $c->param('passwd') || '';
        return $c->l('lw_INVALID_PSK') unless ($passwd ne '' && $passwd !~ /"/);
        $rec->set_prop('passwd', $passwd);
    } ## end if ($security eq 'secret')

    if ($security eq 'rsasig') {
        my $left  = $c->param('leftrsasig')  || '';
        my $right = $c->param('rightrsasig') || '';
        return $c->l('lw_INVALID_RSA') unless validate_rsakey($left);
        return $c->l('lw_INVALID_RSA') unless validate_rsakey($right);
        $rec->set_prop('leftrsasig',  $left);
        $rec->set_prop('rightrsasig', $right);
    } ## end if ($security eq 'rsasig')

    if ($security eq 'certs') {
        my $leftcert  = $c->param('leftcert')  || '';
        my $rightcert = $c->param('rightcert') || '';
        return $c->l('lw_INVALID_CERTNAME') unless ($leftcert =~ /^[\w\.\- ]+$/);
        $rec->set_prop('leftcert', $leftcert);
        set_or_delete($conn, 'rightcert', $rightcert);

        # optional PKCS#12 upload
        my $upload = $c->req->upload('p12file');
        if ($upload && $upload->size) {
            return $c->l('lw_NOT_A_P12') unless $upload->filename =~ /\.p12$/i;
            my $conn_ok = validate_conn_name($c, $conn);
            return $conn_ok unless $conn_ok eq 'OK';
            my $FH;
            if (!open($FH, '>', "$p12dir/$conn.p12")) {
                return $c->l('lw_ERROR_OPENING_P12');
            } ## end if (!open($FH, '>', "$p12dir/$conn.p12"))
            binmode $FH;
            print $FH $upload->slurp;
            close $FH;
            chmod 0600, "$p12dir/$conn.p12";
            esmith::util::chownFile('root', 'root', "$p12dir/$conn.p12");
        } ## end if ($upload && $upload->size)
    } ## end if ($security eq 'certs')

    return signal_update($c, $conn);
} ## end sub write_keys

#    generate an RSA public key with libreswan itself,
#    returns the key or an empty string on failure
sub gen_rsakey {
    my ($c)  = @_;
    # libreswan 4 requires 2192 bits or more and stores the pair in the
    # NSS database, printing its CKAID; the public key then comes from
    # showhostkey
    my $out = `timeout 300 /usr/sbin/ipsec rsasigkey 4096 2>/dev/null`;
    if ($out =~ /CKAID\s+(\S+)/i) {
        my $pub = `/usr/sbin/ipsec showhostkey --left --ckaid $1 2>/dev/null`;
        if ($pub =~ /(0s[A-Za-z0-9\+\/\=]+)/) {
            return $1;
        } ## end if ($pub =~ /(0s[A-Za-z0-9\+\/\=]+)/)
    } ## end if ($out =~ /CKAID\s+(\S+)/i)
    # older rsasigkey printed the full pubkey= line
    if ($out =~ /^pubkey\s*=\s*(0s[A-Za-z0-9\+\/\=]+)/m) {
        return $1;
    } ## end if ($out =~ /^pubkey\s*=\s*(0s[A-Za-z0-9\+\/\=]+)/m)
    return '';
} ## end sub gen_rsakey

#    check an rsasigkey value looks like a public key
sub validate_rsakey {
    my ($key) = @_;
    return 0 unless $key;
    # either the full pubkey= line or a base64 blob
    return 1 if $key =~ /^pubkey\s*=\s*0s[A-Za-z0-9\+\/\=]+/;
    return 1 if $key =~ /^0s[A-Za-z0-9\+\/\=]+$/;
    return 0;
} ## end sub validate_rsakey

#=============================================================
# helpers
#=============================================================

#    raise the contrib update event, returns 'OK' or a localized error
sub signal_update {
    my ($c, $arg) = @_;
    $arg = '' unless defined $arg;
    # never let a user provided value reach signal-event
    my ($safe) = $arg =~ /^([a-zA-Z0-9][\_\-\.a-zA-Z0-9]*)$/;
    return $c->l('lw_ERROR_OCCURED') unless ($arg eq '' || defined $safe);
    my @cmd = ('/sbin/e-smith/signal-event', $event);
    push @cmd, $safe if $arg ne '';
    if (system(@cmd) != 0) {
        return $c->l('lw_ERROR_OCCURED');
    } ## end if (system('/sbin/e-smith/signal-event'...))
    return 'OK';
} ## end sub signal_update

#    return the content of a file, or an empty string
sub read_file {
    my $file = shift;
    my $ret  = '';
    my $FH;
    if (open($FH, '<', $file)) {
        binmode $FH;
        $ret .= $_ while (<$FH>);
        close $FH;
    } ## end if (open($FH, '<', $file))
    return $ret;
} ## end sub read_file

#    select options as [[label, value], ...]
sub get_security_options {
    my ($c) = @_;
    return [
        [ ( $c->l('lw_PSK') )   => 'secret' ],
        [ ( $c->l('lw_RSA') )   => 'rsasig' ],
        [ ( $c->l('lw_CERTS') ) => 'certs' ],
    ];
} ## end sub get_security_options

sub get_ikever_options {
    my ($c) = @_;
    return [
        [ 'IKEv2' => 'ikev2' ],
        [ 'IKEv1' => 'ikev1' ],
    ];
} ## end sub get_ikever_options

sub get_auto_options {
    my ($c) = @_;
    return [
        [ ( $c->l('lw_AUTO_ADD') )      => 'add' ],
        [ ( $c->l('lw_AUTO_START') )    => 'start' ],
        [ ( $c->l('lw_AUTO_ONDEMAND') ) => 'ondemand' ],
    ];
} ## end sub get_auto_options

sub get_iptype_options {
    my ($c) = @_;
    return [
        [ ( $c->l('lw_IPTYPE_STATIC') )    => 'static' ],
        [ ( $c->l('lw_IPTYPE_STATTODYN') ) => 'stattodyn' ],
        [ ( $c->l('lw_IPTYPE_DYNTOSTAT') ) => 'dyntostat' ],
    ];
} ## end sub get_iptype_options

#    validations

#    the connection name only holds allowed characters (max 20)
sub validate_conn_name {
    my ($c, $conn_name) = @_;
    unless ($conn_name =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]{0,19})$/) {
        return $c->l('lw_INVALID_CHARS', $conn_name);
    } ## end unless ($conn_name =~ /^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]{0,19})$/...)
    return 'OK';
} ## end sub validate_conn_name

#    check the entry is a valid ip or hostname
sub is_hostname_or_ip {
    my ($c, $host) = @_;
    return 'OK' if valid_ip_number($host);
    return 'OK' if $host =~ m/^([a-zA-Z0-9][\_\.\-a-zA-Z0-9]*)$/;
    return $c->l('lw_NOT_A_VALID_HOSTNAME_OR_IP');
} ## end sub is_hostname_or_ip

#    check the entry is empty or a x.x.x.x/y.y.y.y or x.x.x.x/nn subnet
sub is_valid_subnet_or_empty {
    my ($c, $net) = @_;
    return 'OK' unless $net;
    return $c->l('lw_INVALID_NET') unless $net =~ m|^([\d\.]+)/([\d\.]+)$|;
    return 'OK' if Net::IP->new("$1/$2");
    return $c->l('lw_INVALID_NET');
} ## end sub is_valid_subnet_or_empty

#    check the string is a valid ip number
sub valid_ip_number {
    my ($ip) = @_;
    return 0 unless defined $ip && $ip ne '';
    return Net::IP->new($ip) ? 1 : 0;
} ## end sub valid_ip_number

1;
