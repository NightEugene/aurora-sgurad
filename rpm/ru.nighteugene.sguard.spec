# Официальный пример KeyStore не запрашивает permission Keystore.
# Это разрешение открывает ~/.softhsm в песочнице и отклоняется профилем
# regular в SDK 5.2.1.200. Для отдельной сборки: --with keystore_permission.
%bcond_with keystore_permission

Name:       ru.nighteugene.sguard
Version:    1.1.1
Release:    1
Summary:    Steam Guard / TOTP authenticator
License:    GPLv3
URL:        https://github.com/nighteugene/aurora-sgurad
Source0:    %{name}-%{version}.tar.bz2

BuildRequires: pkgconfig(Qt5Core)
BuildRequires: pkgconfig(Qt5Gui)
BuildRequires: pkgconfig(Qt5Qml)
BuildRequires: pkgconfig(Qt5Quick)
BuildRequires: pkgconfig(Qt5Network)
BuildRequires: pkgconfig(Qt5Multimedia)
BuildRequires: pkgconfig(qca2-qt5)
BuildRequires: pkgconfig(auroraapp)

%description
TOTP authenticator with Steam Guard (maFile) support for Aurora OS.

%prep
%setup -q

%build
%qmake5
%make_build

%install
%make_install INSTALL_ROOT=%{buildroot}
%if %{with keystore_permission}
sed -i '/^Permissions=/s/$/;Keystore/' %{buildroot}%{_datadir}/applications/%{name}.desktop
%endif

%files
%defattr(-,root,root,-)
%dir %{_datadir}/%{name}
%dir %{_datadir}/%{name}/licenses
%license %{_datadir}/%{name}/licenses/LICENSE
%dir %{_datadir}/%{name}/licenses/quirc
%dir %{_datadir}/%{name}/licenses/qrcodegen
%license %{_datadir}/%{name}/licenses/quirc/LICENSE
%license %{_datadir}/%{name}/licenses/qrcodegen/LICENSE
/usr/bin/ru.nighteugene.sguard
/usr/share/applications/ru.nighteugene.sguard.desktop
/usr/share/icons/hicolor/86x86/apps/ru.nighteugene.sguard.png
/usr/share/icons/hicolor/108x108/apps/ru.nighteugene.sguard.png
/usr/share/icons/hicolor/128x128/apps/ru.nighteugene.sguard.png
/usr/share/icons/hicolor/172x172/apps/ru.nighteugene.sguard.png

%changelog
* Tue Dec 15 2026 Eugene Todoruk <nighteugene@ya.ru> 1.1.1-1
- Update the SGuard application icon

* Wed Dec 09 2026 Eugene Todoruk <nighteugene@ya.ru> 1.1.0-1
- Add multiple Steam accounts and account selection

* Wed Dec 09 2026 Eugene Todoruk <nighteugene@ya.ru> 1.0.3-1
- Fix Steam confirmation requests and QR login session recovery

* Thu Oct 15 2026 Eugene Todoruk <nighteugene@ya.ru> 1.0.2-1
- Store account data in the persistent application config directory on first launch

* Wed Oct 14 2026 Eugene Todoruk <nighteugene@ya.ru> 1.0.1-1
- First public release: Steam Guard, Aurora KeyStore and password-protected backups
