%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

Name:           anonymous-server
Version:        %{app_version}
Release:        1
Summary:        Serveur relais Anonymous
License:        Proprietary
Requires(pre):  shadow-utils
# Le paquet crée lui-même ce compte (%%pre) : sans ces « Provides », la
# dépendance group(anonymous) ajoutée par rpm (%%attr) reste insatisfaite.
Provides:       user(anonymous)
Provides:       group(anonymous)

%description
Serveur relais de messages chiffrés, exécuté sous un utilisateur dédié.

%install
install -Dm0755 %{_sourcedir}/anonymous-server %{buildroot}/usr/bin/anonymous-server
install -Dm0640 %{_sourcedir}/server.toml %{buildroot}/etc/anonymous/server.toml
install -Dm0644 %{_sourcedir}/anonymous-server.service %{buildroot}/usr/lib/systemd/system/anonymous-server.service

%pre
getent group anonymous >/dev/null || groupadd --system anonymous
getent passwd anonymous >/dev/null || useradd --system --gid anonymous \
    --home-dir /var/lib/anonymous --shell /sbin/nologin anonymous

%post
install -d -o anonymous -g anonymous -m 0700 /var/lib/anonymous /var/lib/anonymous/files /var/log/anonymous
systemctl daemon-reload >/dev/null 2>&1 || :

%preun
if [ "$1" -eq 0 ]; then
    systemctl disable --now anonymous-server.service >/dev/null 2>&1 || :
fi

%postun
systemctl daemon-reload >/dev/null 2>&1 || :
if [ "$1" -ge 1 ]; then
    systemctl try-restart anonymous-server.service >/dev/null 2>&1 || :
fi

%files
/usr/bin/anonymous-server
/usr/lib/systemd/system/anonymous-server.service
%dir /etc/anonymous
%config(noreplace) %attr(0640,root,anonymous) /etc/anonymous/server.toml
