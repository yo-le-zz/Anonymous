# Binaire déjà compilé : ne pas le « strip » (cela casserait le format onefile).
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

Name:           anonymous
Version:        %{app_version}
Release:        1
Summary:        Client de chat chiffré de bout en bout, post-quantique
License:        Proprietary

%description
Client terminal Anonymous : chat de groupe chiffré, sans compte.

%install
install -Dm0755 %{_sourcedir}/anonymous %{buildroot}/usr/bin/anonymous
install -Dm0644 %{_sourcedir}/README.md %{buildroot}/usr/share/doc/anonymous/README.md

%files
/usr/bin/anonymous
/usr/share/doc/anonymous/README.md
