import {
  AmbientLight, BoxGeometry, CanvasTexture, CylinderGeometry, DirectionalLight, Group, Mesh,
  MeshStandardMaterial, OrthographicCamera, Raycaster, Scene, SRGBColorSpace, Vector2, WebGLRenderer,
} from 'three'
import { RoundedBoxGeometry } from 'three/examples/jsm/geometries/RoundedBoxGeometry.js'

// A schematic assembly. Each independently selectable layer represents one software module.
export function assembly(canvas: HTMLCanvasElement) {
  const renderer = new WebGLRenderer({ canvas, antialias: true, alpha: true })
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2))
  const world = new Scene()
  const camera = new OrthographicCamera(-6, 6, 6, -6, .1, 100)
  const key = new DirectionalLight(0xfffaf3, 2.45)
  key.position.set(-5, 9, 6)
  const rim = new DirectionalLight(0xd2dbff, 2)
  rim.position.set(6, 4, -4)
  world.add(key, rim, new AmbientLight(0xffffff, 1.45))
  const colors = [0x243649, 0x4c46da, 0x287583, 0x374963, 0x518a9c, 0x5952da, 0x28384b]
  const steel = 0xb7c9d6
  const brass = 0xe7a64e
  const ink = 0x142334
  const materials = new Map<number, MeshStandardMaterial>()
  const geometries = new Map<string, BoxGeometry | CylinderGeometry>()
  const plates = colors.map((color, i) => {
    const group = new Group()
    group.userData.index = i
    world.add(group)
    function add(geometry: BoxGeometry | CylinderGeometry, tint: number, x: number, y: number, z: number) {
      if (!materials.has(tint)) materials.set(tint, new MeshStandardMaterial({
        color: tint, metalness: tint === steel || tint === brass ? .45 : .12, roughness: .48,
      }))
      const mesh = new Mesh(geometry, materials.get(tint))
      mesh.position.set(x, y, z)
      group.add(mesh)
      return mesh
    }
    function box(w: number, h: number, depth: number, tint: number, x = 0, y = 0, z = 0, radius = .02) {
      const id = [w,h,depth,radius].join('/')
      if (!geometries.has(id)) geometries.set(id, new RoundedBoxGeometry(w,h,depth,2,radius))
      return add(geometries.get(id)!, tint, x,y,z)
    }
    function pin(x: number, y: number, z: number, r: number, length: number, tint: number) {
      const id = [r,length].join('/')
      if (!geometries.has(id)) geometries.set(id, new CylinderGeometry(r,r,length,24))
      add(geometries.get(id)!, tint,x,y,z).rotation.x = Math.PI / 2
    }
    const cover = i === 0 || i === 6
    const width = cover ? 3.28 : 3.06
    const body = box(width,width,cover ? .46 : .26,color,0,0,0,.2)
    body.material = body.material.clone()
    const accent = box(width-.1,width-.1,.055,cover ? ink : steel,0,0,-(cover ? .21 : .145))
    accent.material = accent.material.clone()
    for (const x of [-1.25,1.25]) {
      for (const y of [-1.25,1.25]) {
        pin(x,y,cover ? .226 : .14,.096,.035,ink)
        pin(x,y,cover ? .247 : .165,.06,.025,steel)
        if (i) pin(x,y,.22,.038,.12,steel)
      }
    }
    if (cover) {
      for (let j = -5; j <= 5; j++) box(.02,.095,.23,ink,1.64,j*.19,0)
      for (let j = 0; j < 3; j++) pin(.83+j*.16,-1.02,.235,.035,.02,j ? steel : 0x69ffd5)
    }
    else {
      box(2.15,2.14,.065,ink,0,0,.14,.08)
      box(1.7,1.7,.1,color,0,0,.19,.09)
      for (let j = -4; j <= 4; j++) {
        box(.23,.075,.05,brass,1.16,j*.2,.155)
        box(.075,.23,.05,brass,j*.2,1.16,.155)
      }
      box(.12,1.28,.2,ink,1.52,0,0)
      for (let j = -3; j <= 3; j++) box(.04,.095,.1,brass,1.59,j*.16,0)
    }
    const face = document.createElement('canvas')
    face.width = face.height = 256
    const ctx = face.getContext('2d')!
    const texture = new CanvasTexture(face)
    texture.colorSpace = SRGBColorSpace
    const badge = box(1.55,1.55,.006,steel,0,0,.25)
    badge.material = new MeshStandardMaterial({ map: texture, transparent: true })
    function label() {
      ctx.clearRect(0,0,256,256)
      ctx.fillStyle = '#eaf2ff'
      if (i === 0) {
        ctx.save()
        ctx.scale(4,4)
        ctx.fill(new Path2D('M32 5 Q42 12 56 12 V25 Q56 50 32 59 Q8 50 8 25 V12 Q22 12 32 5'))
        ctx.globalCompositeOperation = 'destination-out'
        ctx.fill(new Path2D('M32 28 C22 17 11 31 32 43 C53 31 42 17 32 28'))
        ctx.restore()
      }
      else {
        ctx.font = 'bold 38px monospace'
        ctx.textAlign = 'center'
        ctx.fillText(String(i + 1).padStart(2, '0'),194,78)
      }
      texture.needsUpdate = true
    }
    label()
    return { group, body, accent, badge, texture }
  })

  const ray = new Raycaster()
  function pick(x: number, y: number) {
    const bounds = canvas.getBoundingClientRect()
    ray.setFromCamera(new Vector2(2*(x-bounds.left)/bounds.width-1,1-2*(y-bounds.top)/bounds.height),camera)
    return ray.intersectObjects(world.children)[0]?.object.parent?.userData.index as number | undefined
  }
  function draw(names: string[], selected: number, spread: number, yaw: number, pitch: number, zoom: number) {
    const w = canvas.clientWidth, h = canvas.clientHeight
    if (!w || !h) return
    if (canvas.width !== Math.floor(w * renderer.getPixelRatio()) || canvas.height !== Math.floor(h * renderer.getPixelRatio())) renderer.setSize(w,h,false)
    const width = Math.max(12.4, 9.6*w/h)/zoom
    camera.right = width/2
    camera.left = -camera.right
    camera.top = width*h/w/2
    camera.bottom = -camera.top
    camera.position.set(20*Math.sin(yaw)*Math.cos(pitch),20*Math.sin(pitch),20*Math.cos(yaw)*Math.cos(pitch))
    camera.lookAt(0,0,0)
    camera.updateProjectionMatrix()
    plates.forEach(({ group, body, accent }, i) => {
      group.visible = i < names.length
      if (!group.visible) return
      group.position.z = ((names.length-1)/2-i)*(.54+spread*1.25)
      body.material.emissive.setHex(i === selected ? 0x251e66 : 0)
      accent.material.color.setHex(i === selected ? 0x938cff : i === 0 || i === 6 ? ink : steel)
    })
    renderer.render(world, camera)
  }
  function dispose() {
    plates.forEach(({body,accent,badge,texture}) => {
      for (const item of [body,accent,badge]) item.material.dispose()
      texture.dispose()
    })
    geometries.forEach(g => g.dispose())
    materials.forEach(m => m.dispose())
    renderer.dispose()
  }
  return { draw, pick, dispose }
}
