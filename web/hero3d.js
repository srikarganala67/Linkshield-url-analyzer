/* LinkShield original shield scene. Three.js is pinned in index.html (cdnjs 0.160.0). */
(() => {
    "use strict";

    if (!window.THREE) return; // Keep the CSS illustration visible if the CDN is unavailable.

    const THREE = window.THREE;
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const instances = [];

    function makeShieldShape(width, height) {
        const w = width / 2;
        const h = height / 2;
        const shape = new THREE.Shape();
        shape.moveTo(0, h);
        shape.bezierCurveTo(w * .34, h * .83, w * .76, h * .69, w * .93, h * .62);
        shape.lineTo(w * .84, -h * .28);
        shape.bezierCurveTo(w * .78, -h * .58, w * .36, -h * .88, 0, -h);
        shape.bezierCurveTo(-w * .36, -h * .88, -w * .78, -h * .58, -w * .84, -h * .28);
        shape.lineTo(-w * .93, h * .62);
        shape.bezierCurveTo(-w * .76, h * .69, -w * .34, h * .83, 0, h);
        return shape;
    }

    function createScene(canvas) {
        const stage = canvas.closest(".hero-stage");
        if (!stage) return null;

        let renderer;
        try {
            renderer = new THREE.WebGLRenderer({ canvas, alpha: true, antialias: true, powerPreference: "low-power" });
        } catch (error) {
            return null;
        }

        renderer.setClearColor(0x000000, 0);
        renderer.outputColorSpace = THREE.SRGBColorSpace;
        renderer.toneMapping = THREE.ACESFilmicToneMapping;
        renderer.toneMappingExposure = 1.15;
        const mobile = window.matchMedia("(max-width: 700px)").matches;
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, mobile ? 1.25 : 1.6));

        const scene = new THREE.Scene();
        const camera = new THREE.PerspectiveCamera(34, 1, .1, 50);
        camera.position.set(0, 0, 8.2);

        scene.add(new THREE.HemisphereLight(0xc9c8d0, 0x13080a, 1.7));
        const key = new THREE.DirectionalLight(0xffe8e8, 3.0);
        key.position.set(-3.4, 4.6, 5.2);
        scene.add(key);
        const rim = new THREE.PointLight(0xff2338, 39, 9, 2);
        rim.position.set(3.2, .3, 1.8);
        scene.add(rim);
        const fill = new THREE.PointLight(0x9ca3bc, 13, 8, 2);
        fill.position.set(-3, -1.5, 2.8);
        scene.add(fill);
        const lowRed = new THREE.PointLight(0x9e101d, 25, 8, 2);
        lowRed.position.set(0, -3.2, -1.7);
        scene.add(lowRed);

        const root = new THREE.Group();
        scene.add(root);
        const calm = stage.classList.contains("hero-stage-workspace");
        const scale = calm ? .76 : 1;
        root.scale.setScalar(scale);

        const shieldGeometry = new THREE.ExtrudeGeometry(makeShieldShape(2.32, 3.05), {
            depth: .25, bevelEnabled: true, bevelThickness: .09, bevelSize: .075, bevelSegments: 4, curveSegments: 12
        });
        shieldGeometry.computeVertexNormals();
        const shield = new THREE.Mesh(shieldGeometry, new THREE.MeshPhysicalMaterial({
            color: 0x55545a, metalness: .88, roughness: .27, clearcoat: .65, clearcoatRoughness: .23
        }));
        shield.position.z = -.17;
        root.add(shield);

        const insetGeometry = new THREE.ExtrudeGeometry(makeShieldShape(1.98, 2.67), {
            depth: .018, bevelEnabled: false, curveSegments: 12
        });
        const inset = new THREE.Mesh(insetGeometry, new THREE.MeshStandardMaterial({
            color: 0x151316, metalness: .62, roughness: .42, emissive: 0x170508, emissiveIntensity: .8,
            side: THREE.DoubleSide
        }));
        inset.position.z = .106;
        root.add(inset);

        const innerEdge = new THREE.LineLoop(
            new THREE.EdgesGeometry(new THREE.ExtrudeGeometry(makeShieldShape(1.89, 2.56), { depth: .002, bevelEnabled: false, curveSegments: 12 })),
            new THREE.LineBasicMaterial({ color: 0xd44350, transparent: true, opacity: .48 })
        );
        innerEdge.position.z = .132;
        root.add(innerEdge);

        const ringMetal = new THREE.MeshPhysicalMaterial({
            color: 0xb7b5b9, metalness: .94, roughness: .2, clearcoat: .8, clearcoatRoughness: .16
        });
        const ringDark = new THREE.MeshPhysicalMaterial({
            color: 0x77767b, metalness: .96, roughness: .24, clearcoat: .75, clearcoatRoughness: .18
        });
        const linkA = new THREE.Mesh(new THREE.TorusGeometry(.48, .115, 16, 72), ringMetal);
        linkA.position.set(-.14, .08, .39);
        linkA.rotation.z = -.68;
        root.add(linkA);
        const linkB = new THREE.Mesh(new THREE.TorusGeometry(.48, .115, 16, 72), ringDark);
        linkB.position.set(.19, -.06, .44);
        linkB.rotation.set(.7, .85, .64);
        root.add(linkB);

        const orbitGroup = new THREE.Group();
        scene.add(orbitGroup);
        const orbitMaterial = new THREE.MeshBasicMaterial({ color: 0x94232d, transparent: true, opacity: .52 });
        const orbitA = new THREE.Mesh(new THREE.TorusGeometry(2.28, .006, 4, 140), orbitMaterial);
        orbitA.rotation.set(.34, .18, -.39);
        orbitGroup.add(orbitA);
        const orbitB = new THREE.Mesh(new THREE.TorusGeometry(2.02, .005, 4, 140), new THREE.MeshBasicMaterial({ color: 0x614047, transparent: true, opacity: .39 }));
        orbitB.rotation.set(1.05, -.56, .52);
        orbitGroup.add(orbitB);

        const particleCount = mobile ? 46 : 86;
        const positions = new Float32Array(particleCount * 3);
        const colors = new Float32Array(particleCount * 3);
        for (let i = 0; i < particleCount; i++) {
            const angle = Math.random() * Math.PI * 2;
            const radius = 2.35 + Math.random() * 1.15;
            positions[i * 3] = Math.cos(angle) * radius;
            positions[i * 3 + 1] = (Math.random() - .5) * 5.2;
            positions[i * 3 + 2] = (Math.random() - .5) * 2.8;
            const warm = .38 + Math.random() * .42;
            colors[i * 3] = warm;
            colors[i * 3 + 1] = .055 + Math.random() * .07;
            colors[i * 3 + 2] = .075 + Math.random() * .08;
        }
        const particleGeometry = new THREE.BufferGeometry();
        particleGeometry.setAttribute("position", new THREE.BufferAttribute(positions, 3));
        particleGeometry.setAttribute("color", new THREE.BufferAttribute(colors, 3));
        const particles = new THREE.Points(particleGeometry, new THREE.PointsMaterial({
            size: mobile ? .026 : .032, vertexColors: true, transparent: true, opacity: .78, sizeAttenuation: true
        }));
        scene.add(particles);

        const pointer = { x: 0, y: 0, tx: 0, ty: 0 };
        const onPointer = (event) => {
            const rect = stage.getBoundingClientRect();
            if (!rect.width || !rect.height) return;
            pointer.tx = ((event.clientX - rect.left) / rect.width - .5) * 2;
            pointer.ty = ((event.clientY - rect.top) / rect.height - .5) * 2;
        };
        const onPointerLeave = () => { pointer.tx = 0; pointer.ty = 0; };
        stage.addEventListener("pointermove", onPointer, { passive: true });
        stage.addEventListener("pointerleave", onPointerLeave, { passive: true });

        let inView = true;
        let frameId = 0;
        let elapsed = 0;
        let previous = 0;
        let disposed = false;
        const resize = () => {
            if (disposed) return;
            const width = Math.max(1, stage.clientWidth);
            const height = Math.max(1, stage.clientHeight);
            renderer.setSize(width, height, false);
            camera.aspect = width / height;
            camera.updateProjectionMatrix();
            if (reducedMotion.matches) renderer.render(scene, camera);
        };
        const resizeObserver = new ResizeObserver(resize);
        resizeObserver.observe(stage);
        const intersection = new IntersectionObserver((entries) => {
            inView = Boolean(entries[0] && entries[0].isIntersecting);
            schedule();
        }, { threshold: 0.01 });
        intersection.observe(stage);

        function stop() {
            if (frameId) cancelAnimationFrame(frameId);
            frameId = 0;
            previous = 0;
        }
        function schedule() {
            const screen = stage.closest(".screen");
            const activeScreen = !screen || screen.classList.contains("is-active");
            const shouldAnimate = !disposed && inView && activeScreen && document.visibilityState === "visible" && !reducedMotion.matches;
            if (!shouldAnimate) {
                stop();
                if (!disposed && document.visibilityState === "visible" && activeScreen) renderer.render(scene, camera);
                return;
            }
            if (!frameId) frameId = requestAnimationFrame(draw);
        }
        function draw(now) {
            frameId = 0;
            if (disposed || document.visibilityState !== "visible") return;
            const screen = stage.closest(".screen");
            if (screen && !screen.classList.contains("is-active")) return;
            const dt = previous ? Math.min((now - previous) / 1000, .05) : 0;
            previous = now;
            elapsed += dt;
            pointer.x += (pointer.tx - pointer.x) * .035;
            pointer.y += (pointer.ty - pointer.y) * .035;
            const strength = calm ? .48 : 1;
            root.rotation.y = Math.sin(elapsed * .24) * .09 * strength + pointer.x * .16 * strength;
            root.rotation.x = Math.sin(elapsed * .18) * .045 * strength - pointer.y * .12 * strength;
            root.rotation.z = Math.sin(elapsed * .2) * .012 * strength;
            orbitGroup.rotation.z = elapsed * .018 * strength;
            orbitGroup.rotation.y = Math.sin(elapsed * .11) * .025;
            particles.rotation.y = elapsed * .006;
            renderer.render(scene, camera);
            frameId = requestAnimationFrame(draw);
        }
        const onVisibility = () => schedule();
        const onViewChange = () => schedule();
        const onMotionChange = () => { resize(); schedule(); };
        const onContextLost = (event) => {
            event.preventDefault();
            disposed = true;
            stop();
            stage.classList.remove("is-webgl");
            renderer.dispose();
        };
        document.addEventListener("visibilitychange", onVisibility);
        document.addEventListener("linkshield:viewchange", onViewChange);
        reducedMotion.addEventListener?.("change", onMotionChange);
        canvas.addEventListener("webglcontextlost", onContextLost, false);

        resize();
        stage.classList.add("is-webgl");
        schedule();
        instances.push({ stage, renderer, scene, camera, dispose() {
            disposed = true;
            stop();
            resizeObserver.disconnect();
            intersection.disconnect();
            stage.removeEventListener("pointermove", onPointer);
            stage.removeEventListener("pointerleave", onPointerLeave);
            document.removeEventListener("visibilitychange", onVisibility);
            document.removeEventListener("linkshield:viewchange", onViewChange);
            reducedMotion.removeEventListener?.("change", onMotionChange);
            renderer.dispose();
        } });
        return true;
    }

    document.querySelectorAll(".shield-canvas").forEach(createScene);
    window.linkShield3D = { initialized: instances.length, scenes: instances };
})();
