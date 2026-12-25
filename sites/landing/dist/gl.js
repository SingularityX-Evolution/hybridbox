// The small part of WebGL2 this page needs: programs, meshes, a render target, a camera.

// Only a real graphics chip is of use here. A renderer in software would need minutes for one good picture.
let float, parallel, sharper, sharpest;
export function openContext(anySpeed) {
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2', { alpha: true, antialias: true, premultipliedAlpha: true, powerPreference: 'high-performance', failIfMajorPerformanceCaveat: !anySpeed });
    const more = gl && gl.getExtension('WEBGL_debug_renderer_info');
    const name = gl ? String(gl.getParameter(more ? more.UNMASKED_RENDERER_WEBGL : gl.RENDERER)) : '';
    if (!gl || (!anySpeed && /swiftshader|llvmpipe|softpipe|software|basic render/i.test(name))) return null;
    // questions to the driver are asked now: later they would wait for the shaders to be compiled
    float = Boolean(gl.getExtension('EXT_color_buffer_float') || gl.getExtension('EXT_color_buffer_half_float'));
    parallel = gl.getExtension('KHR_parallel_shader_compile');
    sharper = gl.getExtension('EXT_texture_filter_anisotropic');
    sharpest = sharper ? Math.min(16, gl.getParameter(sharper.MAX_TEXTURE_MAX_ANISOTROPY_EXT)) : 1;
    return gl;
  } catch {
    return null;
  }
}

export function buildProgram(gl, vertexSource, fragmentSource) {
  const program = gl.createProgram();
  const shaders = [[gl.VERTEX_SHADER, vertexSource], [gl.FRAGMENT_SHADER, fragmentSource]].map(([type, source]) => {
    const shader = gl.createShader(type);
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    gl.attachShader(program, shader);
    return shader;
  });
  gl.linkProgram(program);
  return { program, shaders, uniforms: null };
}

// Some drivers compile in the background; wait there instead of blocking the page.
export async function programsReady(gl, list) {
  if (parallel) {
    const until = performance.now() + 8000;
    while (performance.now() < until && list.some((p) => !gl.getProgramParameter(p.program, parallel.COMPLETION_STATUS_KHR))) {
      await new Promise((resolve) => setTimeout(resolve, 30));
    }
  }
  for (const p of list) {
    if (!gl.getProgramParameter(p.program, gl.LINK_STATUS)) {
      throw new Error(p.shaders.map((s) => gl.getShaderInfoLog(s)).join('\n') || gl.getProgramInfoLog(p.program) || 'link failed');
    }
    p.uniforms = [];
    const count = gl.getProgramParameter(p.program, gl.ACTIVE_UNIFORMS);
    for (let i = 0; i < count; i++) {
      const info = gl.getActiveUniform(p.program, i);
      p.uniforms.push({ name: info.name.replace('[0]', ''), type: info.type, array: info.size > 1, location: gl.getUniformLocation(p.program, info.name) });
    }
  }
}

// values are looked up by uniform name in each source object in turn
export function setUniforms(gl, p, ...sources) {
  for (const u of p.uniforms) {
    let value;
    for (const source of sources) if (u.name in source) value = source[u.name];
    if (value === undefined) continue;
    switch (u.type) {
      case gl.FLOAT: u.array ? gl.uniform1fv(u.location, value) : gl.uniform1f(u.location, value); break;
      case gl.INT: case gl.BOOL: gl.uniform1i(u.location, value); break;
      case gl.FLOAT_VEC2: gl.uniform2fv(u.location, value); break;
      case gl.FLOAT_VEC3: gl.uniform3fv(u.location, value); break;
      case gl.FLOAT_VEC4: gl.uniform4fv(u.location, value); break;
      case gl.FLOAT_MAT4: gl.uniformMatrix4fv(u.location, false, value); break;
      case gl.SAMPLER_2D: gl.uniform1i(u.location, value); break;
      default: break;
    }
  }
}

function buffer(gl, target, data) {
  const b = gl.createBuffer();
  gl.bindBuffer(target, b);
  gl.bufferData(target, data, gl.STATIC_DRAW);
  return b;
}

export function buildMesh(gl, shape) {
  const array = gl.createVertexArray();
  gl.bindVertexArray(array);
  buffer(gl, gl.ARRAY_BUFFER, shape.position);
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 0, 0);
  buffer(gl, gl.ARRAY_BUFFER, shape.normal);
  gl.enableVertexAttribArray(1);
  gl.vertexAttribPointer(1, 3, gl.FLOAT, false, 0, 0);
  buffer(gl, gl.ELEMENT_ARRAY_BUFFER, shape.index);
  gl.bindVertexArray(null);
  return { array, count: shape.index.length };
}

export function buildPoints(gl, data, size) {
  const array = gl.createVertexArray();
  gl.bindVertexArray(array);
  buffer(gl, gl.ARRAY_BUFFER, data);
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, size, gl.FLOAT, false, 0, 0);
  gl.bindVertexArray(null);
  return { array, count: data.length / size };
}

export function buildTarget(gl, width, height = width) {
  const texture = gl.createTexture();
  gl.bindTexture(gl.TEXTURE_2D, texture);
  if (float) gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA16F, width, height, 0, gl.RGBA, gl.HALF_FLOAT, null);
  else gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, width, height, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
  for (const [name, value] of [[gl.TEXTURE_MIN_FILTER, gl.LINEAR], [gl.TEXTURE_MAG_FILTER, gl.LINEAR], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, name, value);
  const frame = gl.createFramebuffer();
  gl.bindFramebuffer(gl.FRAMEBUFFER, frame);
  gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, texture, 0);
  gl.bindFramebuffer(gl.FRAMEBUFFER, null);
  return { texture, frame, width, height, float };
}
export function dropTarget(gl, target) { gl.deleteTexture(target.texture); gl.deleteFramebuffer(target.frame); }

// a texture of the size of the drawing buffer, to copy a drawn picture into
export function buildCopy(gl, width, height) {
  const texture = gl.createTexture();
  gl.bindTexture(gl.TEXTURE_2D, texture);
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA8, width, height, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
  for (const [name, value] of [[gl.TEXTURE_MIN_FILTER, gl.NEAREST], [gl.TEXTURE_MAG_FILTER, gl.NEAREST], [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE], [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE]]) gl.texParameteri(gl.TEXTURE_2D, name, value);
  return texture;
}

// white marks on black, one byte per pixel
export function buildTexture(gl, canvas) {
  const texture = gl.createTexture();
  gl.bindTexture(gl.TEXTURE_2D, texture);
  gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, true);
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.R8, gl.RED, gl.UNSIGNED_BYTE, canvas);
  gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, false);
  gl.generateMipmap(gl.TEXTURE_2D);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
  if (sharper) gl.texParameterf(gl.TEXTURE_2D, sharper.TEXTURE_MAX_ANISOTROPY_EXT, sharpest);
  return texture;
}

// A camera that looks at `target` from `distance`, turned by az and raised by el.
// shiftX and shiftY move the picture on screen, in fractions of its size.
export function aimCamera({ az, el, distance, target, fov, aspect, shiftX, shiftY }) {
  const ca = Math.cos(az), sa = Math.sin(az), ce = Math.cos(el), se = Math.sin(el);
  const back = [sa * ce, se, ca * ce], right = [ca, 0, -sa], up = [-sa * se, ce, -ca * se];
  const eye = target.map((v, i) => v + back[i] * distance);
  const dot = (a) => -(a[0] * eye[0] + a[1] * eye[1] + a[2] * eye[2]);
  const view = new Float32Array([right[0], up[0], back[0], 0, right[1], up[1], back[1], 0, right[2], up[2], back[2], 0, dot(right), dot(up), dot(back), 1]);
  const f = 1 / Math.tan((fov * Math.PI) / 360), near = Math.max(0.5, distance - 14), far = distance + 30;
  const projection = new Float32Array([f / aspect, 0, 0, 0, 0, f, 0, 0, -2 * shiftX, 2 * shiftY, (far + near) / (near - far), -1, 0, 0, (2 * far * near) / (near - far), 0]);
  const forward = back.map((v) => -v);
  const project = (p) => {
    const x = view[0] * p[0] + view[4] * p[1] + view[8] * p[2] + view[12];
    const y = view[1] * p[0] + view[5] * p[1] + view[9] * p[2] + view[13];
    const z = view[2] * p[0] + view[6] * p[1] + view[10] * p[2] + view[14];
    return [(projection[0] * x + projection[8] * z) / -z, (projection[5] * y + projection[9] * z) / -z];
  };
  return { eye, view, projection, forward, project };
}

// position, turn about the upright axis, tilt, and scale
export function placeMatrix(x, y, z, yaw, tilt, sx, sy) {
  const c = Math.cos(yaw), s = Math.sin(yaw), ct = Math.cos(tilt), st = Math.sin(tilt);
  return new Float32Array([c * sx, 0, -s * sx, 0, s * st * sy, ct * sy, c * st * sy, 0, s * ct * sx, -st * sx, c * ct * sx, 0, x, y, z, 1]);
}
