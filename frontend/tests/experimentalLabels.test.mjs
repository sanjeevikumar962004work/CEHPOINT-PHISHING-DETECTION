import assert from 'node:assert/strict';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createServer } from 'vite';

test('Topbar renders Experimental ML, Model Unavailable, and Model Ready accurately', async () => {
  const vite = await createServer({
    server: { middlewareMode: true },
    appType: 'custom',
    logLevel: 'silent',
  });

  try {
    const { Topbar } = await vite.ssrLoadModule('/src/components/Topbar.jsx');
    const baseProps = {
      activePage: 'model',
      health: { status: 'ok', admin_auth_enabled: false },
      healthError: null,
      hasApiKey: false,
      onOpenMobileMenu: () => {},
      onOpenAuth: () => {},
      onRefresh: () => {},
      refreshing: false,
    };

    const expHtml = renderToStaticMarkup(
      React.createElement(Topbar, {
        ...baseProps,
        modelStatus: {
          available: true,
          status: 'experimental_ready',
          is_experimental: true,
          production_ready: false,
        },
      }),
    );
    assert.match(expHtml, /Experimental ML/);
    assert.equal(expHtml.includes('Model Ready'), false);

    const unavailHtml = renderToStaticMarkup(
      React.createElement(Topbar, {
        ...baseProps,
        modelStatus: {
          available: false,
          status: 'model_unavailable',
          is_experimental: false,
          production_ready: null,
        },
      }),
    );
    assert.match(unavailHtml, /Model Unavailable/);
    assert.equal(unavailHtml.includes('Model Ready'), false);

    const prodHtml = renderToStaticMarkup(
      React.createElement(Topbar, {
        ...baseProps,
        modelStatus: {
          available: true,
          status: 'ready',
          is_experimental: false,
          production_ready: true,
        },
      }),
    );
    assert.match(prodHtml, /Model Ready/);
    assert.equal(prodHtml.includes('Experimental ML'), false);
  } finally {
    await vite.close();
  }
});
