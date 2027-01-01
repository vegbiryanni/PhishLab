/* PhishLab showcase interactions: theme toggle, mobile navigation, reveal
   animations, setup tabs, copy buttons and the screenshot lightbox. */
(function () {
  'use strict';

  var root = document.documentElement;
  root.classList.add('js');

  /* Theme ---------------------------------------------------------------- */
  var themeToggle = document.getElementById('theme-toggle');

  function syncThemeButton() {
    if (!themeToggle) return;
    var isDark = root.getAttribute('data-theme') !== 'light';
    themeToggle.setAttribute('aria-label', isDark ? 'Switch to light theme' : 'Switch to dark theme');
    themeToggle.setAttribute('title', isDark ? 'Switch to light theme' : 'Switch to dark theme');
  }

  syncThemeButton();

  if (themeToggle) {
    themeToggle.addEventListener('click', function () {
      var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      root.setAttribute('data-theme', next);
      try {
        window.localStorage.setItem('phishlab.theme', next);
      } catch (error) {
        /* Storage may be blocked; the theme still changes for this page view. */
      }
      syncThemeButton();
    });
  }

  /* Mobile navigation ---------------------------------------------------- */
  var header = document.querySelector('.site-header');
  var menuToggle = document.getElementById('menu-toggle');
  var nav = document.getElementById('site-nav');

  function setMenu(open) {
    if (!header || !menuToggle) return;
    header.classList.toggle('nav-open', open);
    menuToggle.setAttribute('aria-expanded', String(open));
    menuToggle.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
  }

  if (header && menuToggle && nav) {
    menuToggle.addEventListener('click', function () {
      setMenu(!header.classList.contains('nav-open'));
    });

    nav.addEventListener('click', function (event) {
      if (event.target.closest('a')) setMenu(false);
    });

    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && header.classList.contains('nav-open')) {
        setMenu(false);
        menuToggle.focus();
      }
    });

    document.addEventListener('click', function (event) {
      if (header.classList.contains('nav-open') && !header.contains(event.target)) setMenu(false);
    });

    var desktopQuery = window.matchMedia('(min-width: 941px)');
    var closeOnDesktop = function (event) {
      if (event.matches) setMenu(false);
    };
    if (typeof desktopQuery.addEventListener === 'function') {
      desktopQuery.addEventListener('change', closeOnDesktop);
    } else if (typeof desktopQuery.addListener === 'function') {
      desktopQuery.addListener(closeOnDesktop);
    }
  }

  /* Reveal on scroll ----------------------------------------------------- */
  var revealElements = Array.prototype.slice.call(document.querySelectorAll('.reveal'));
  var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (!reduceMotion && 'IntersectionObserver' in window) {
    var observer = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add('is-visible');
            observer.unobserve(entry.target);
          }
        });
      },
      { rootMargin: '0px 0px -6% 0px', threshold: 0.04 }
    );
    revealElements.forEach(function (element) {
      observer.observe(element);
    });
  } else {
    revealElements.forEach(function (element) {
      element.classList.add('is-visible');
    });
  }

  /* Setup tabs ----------------------------------------------------------- */
  var tabs = Array.prototype.slice.call(document.querySelectorAll('.code-tab'));

  function activateTab(tab, moveFocus) {
    tabs.forEach(function (item) {
      var selected = item === tab;
      item.setAttribute('aria-selected', String(selected));
      item.tabIndex = selected ? 0 : -1;
      var panel = document.getElementById(item.getAttribute('aria-controls'));
      if (panel) panel.hidden = !selected;
    });
    if (moveFocus) tab.focus();
  }

  tabs.forEach(function (tab, index) {
    tab.addEventListener('click', function () {
      activateTab(tab, false);
    });
    tab.addEventListener('keydown', function (event) {
      var next = null;
      if (event.key === 'ArrowRight') next = tabs[(index + 1) % tabs.length];
      else if (event.key === 'ArrowLeft') next = tabs[(index - 1 + tabs.length) % tabs.length];
      else if (event.key === 'Home') next = tabs[0];
      else if (event.key === 'End') next = tabs[tabs.length - 1];
      if (next) {
        event.preventDefault();
        activateTab(next, true);
      }
    });
  });

  /* Copy buttons --------------------------------------------------------- */
  Array.prototype.slice.call(document.querySelectorAll('[data-copy]')).forEach(function (button) {
    var shell = button.closest('.code-shell');
    var code = shell ? shell.querySelector('code') : null;
    var label = button.querySelector('span');
    var resetTimer = null;
    if (!code) return;

    function showCopied() {
      button.classList.add('is-copied');
      if (label) label.textContent = 'Copied';
      window.clearTimeout(resetTimer);
      resetTimer = window.setTimeout(function () {
        button.classList.remove('is-copied');
        if (label) label.textContent = 'Copy';
      }, 1800);
    }

    button.addEventListener('click', function () {
      var text = code.textContent || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard
          .writeText(text)
          .then(showCopied)
          .catch(function () {
            fallbackCopy(text);
          });
      } else {
        fallbackCopy(text);
      }
    });

    function fallbackCopy(text) {
      var area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.style.position = 'fixed';
      area.style.opacity = '0';
      document.body.appendChild(area);
      area.select();
      try {
        if (document.execCommand('copy')) showCopied();
      } catch (error) {
        /* Copy is a convenience; the command stays selectable. */
      }
      area.remove();
    }
  });

  /* Screenshot lightbox -------------------------------------------------- */
  var dialog = document.getElementById('lightbox');
  var dialogImage = document.getElementById('lightbox-image');
  var dialogCaption = document.getElementById('lightbox-caption');

  if (dialog && dialogImage && dialogCaption && typeof dialog.showModal === 'function') {
    Array.prototype.slice.call(document.querySelectorAll('[data-lightbox]')).forEach(function (link) {
      link.addEventListener('click', function (event) {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        var href = link.getAttribute('href');
        if (!href) return;
        event.preventDefault();
        var thumbnail = link.querySelector('img');
        dialogImage.src = href;
        dialogImage.alt = thumbnail ? thumbnail.alt : '';
        dialogCaption.textContent = link.getAttribute('data-caption') || (thumbnail ? thumbnail.alt : '');
        dialog.showModal();
        root.classList.add('lightbox-open');
      });
    });

    dialog.addEventListener('close', function () {
      root.classList.remove('lightbox-open');
      dialogImage.removeAttribute('src');
      dialogImage.alt = '';
      dialogCaption.textContent = '';
    });

    dialog.addEventListener('click', function (event) {
      if (event.target === dialog) dialog.close();
    });
  }
})();
