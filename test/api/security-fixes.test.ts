/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

let app: Express
let token: string
const email = 'security-regression@example.test'
const password = 'secure-test-password'

before(async () => {
  app = (await createTestApp()).app
}, { timeout: 60000 })

void describe('security fixes', () => {
  void it('does not let registration select a privileged role', async () => {
    const res = await request(app).post('/api/Users').send({ email, password, role: 'admin' })
    assert.equal(res.status, 201)
    assert.equal(res.body.data.role, 'customer')
    const other = await request(app).post('/api/Users').send({ email: 'other-security@example.test', password, role: 'accounting' })
    assert.equal(other.status, 201)
    assert.equal(other.body.data.role, 'customer')
  })

  void it('rejects SQL injection and accepts valid credentials', async () => {
    for (const injection of ["' OR 1=1--", "admin'--"]) {
      const res = await request(app).post('/rest/user/login').send({ email: injection, password: 'incorrect' })
      assert.equal(res.status, 401)
    }
    const res = await request(app).post('/rest/user/login').send({ email, password })
    assert.equal(res.status, 200)
    token = res.body.authentication.token
    assert.ok(token)
  })

  void it('requires login for reviews and uses the authenticated author', async () => {
    const anonymous = await request(app).put('/rest/products/1/reviews').send({ message: 'test', author: 'Anonymous' })
    assert.equal(anonymous.status, 401)
    const forged = await request(app).put('/rest/products/1/reviews').set('Authorization', `Bearer ${token}`).send({ message: 'security review', author: 'someone-else@example.test' })
    assert.equal(forged.status, 201)
    const reviews = await request(app).get('/rest/products/1/reviews')
    const saved = reviews.body.data.find((review: { message: string }) => review.message === 'security review')
    assert.equal(saved?.author, email)
  })
})
