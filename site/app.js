// Le site public en application : service worker, installation, partage,
// mises à jour et état hors ligne. Le site reste complet sans ce script.
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const standalone = window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  const ios = /iPad|iPhone|iPod/.test(navigator.userAgent)
    || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);

  // Hauteur réelle de l'en-tête collant (encoche, bandeaux sur une ou deux
  // lignes) : les ancres s'arrêtent dessous (scroll-padding-top, style.css).
  const header = document.querySelector('header.top');
  const measure = () => {
    document.documentElement.style.setProperty('--header-height', `${Math.ceil(header.getBoundingClientRect().height)}px`);
  };
  if (header) {
    measure();
    if ('ResizeObserver' in window) new ResizeObserver(measure).observe(header);
    else window.addEventListener('resize', measure);
  }

  // Service worker et mises à jour : on propose de recharger, sans l'imposer.
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', async () => {
      try {
        const registration = await navigator.serviceWorker.register('sw.js');
        // Rechargement seulement à la demande : à la première visite, la prise
        // de contrôle du service worker ne doit pas recharger la page.
        let accepted = false;
        const offer = (worker) => {
          if (!worker || !navigator.serviceWorker.controller) return;
          $('update').hidden = false;
          $('reload').onclick = () => {
            // Déjà acceptée dans un autre onglet : la nouvelle version est
            // active (ou s'active), aucun changement de maître ne viendra ici.
            if (worker.state !== 'installed') {
              window.location.reload();
              return;
            }
            accepted = true;
            worker.postMessage('skipWaiting');
          };
        };
        offer(registration.waiting);
        registration.addEventListener('updatefound', () => {
          const worker = registration.installing;
          worker?.addEventListener('statechange', () => {
            if (worker.state === 'installed') offer(worker);
          });
        });
        navigator.serviceWorker.addEventListener('controllerchange', () => {
          if (accepted) {
            accepted = false;
            window.location.reload();
          }
        });
        // Revérifie la version au retour sur l'application.
        document.addEventListener('visibilitychange', () => {
          if (document.visibilityState === 'visible') registration.update().catch(() => {});
        });
      } catch {
        // Pas de service worker (navigation privée…) : le site fonctionne en ligne.
      }
    });
  }

  // Installation : invite du navigateur (Android, ordinateur), explication sur iPhone et iPad.
  // Deux boutons au plus : en haut de l'accueil et dans le pied de chaque page.
  let prompt = null;
  const installers = document.querySelectorAll('[data-install]');
  const showInstallers = (yes) => installers.forEach((button) => { button.hidden = !yes; });
  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    prompt = event;
    showInstallers(true);
  });
  installers.forEach((button) => button.addEventListener('click', async () => {
    if (!prompt) return;
    prompt.prompt();
    await prompt.userChoice.catch(() => null);
    prompt = null;
    showInstallers(false);
  }));
  const iosInstall = $('ios-install'); // sur l'accueil seulement
  window.addEventListener('appinstalled', () => {
    showInstallers(false);
    if (iosInstall) iosInstall.hidden = true;
  });
  if (ios && !standalone && iosInstall) iosInstall.hidden = false;

  // Partage : feuille de partage du système, sinon copie du lien (sur l'accueil).
  const share = $('share');
  if (share) share.hidden = false;
  share?.addEventListener('click', async () => {
    const data = {
      title: 'ADZERO',
      text: 'Moins de publicités et de traqueurs, sans tricher : local, sans compte, aucune donnée de visionnage.',
      url: document.querySelector('link[rel="canonical"]')?.href || window.location.href,
    };
    try {
      if (navigator.share) {
        await navigator.share(data);
      } else {
        await navigator.clipboard.writeText(data.url);
        share.textContent = 'Lien copié';
        setTimeout(() => { share.textContent = 'Partager ADZERO'; }, 2500);
      }
    } catch {
      // Partage annulé par l'utilisateur.
    }
  });

  // Hors ligne : signalé par le système, ou par le service worker quand il a
  // servi la page depuis l'appareil.
  const offline = (yes) => { $('offline').hidden = !yes; };
  window.addEventListener('online', () => offline(false));
  window.addEventListener('offline', () => offline(true));
  if (!navigator.onLine) offline(true);
  navigator.serviceWorker?.addEventListener('message', (event) => {
    if (event.data === 'offline') offline(true);
  });
})();
