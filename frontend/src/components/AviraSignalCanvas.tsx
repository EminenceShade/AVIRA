import { useEffect, useRef } from "react";

interface AviraSignalCanvasProps {
  callCount: number;
  violationCount: number;
  active: boolean;
}

interface SignalPoint {
  nx: number;
  ny: number;
  layer: number;
  phase: number;
  ox: number;
  oy: number;
  vx: number;
  vy: number;
}

function buildDeterministicField(count: number): SignalPoint[] {
  const points: SignalPoint[] = [];
  for (let i = 0; i < count; i += 1) {
    const t = i / count;
    const lane = (i % 8) / 7;
    const wave =
      Math.sin(t * Math.PI * 6 + lane * 2.1) * 0.16 +
      Math.cos(t * Math.PI * 10 - lane * 1.3) * 0.08;
    points.push({
      nx: (i * 0.61803398875) % 1,
      ny: 0.44 + (lane - 0.5) * 0.52 + wave,
      layer: (i % 3) + 1,
      phase: t * Math.PI * 2,
      ox: 0,
      oy: 0,
      vx: 0,
      vy: 0,
    });
  }
  return points;
}

export function AviraSignalCanvas({
  callCount,
  violationCount,
  active,
}: AviraSignalCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const pointerRef = useRef<{ x: number; y: number; active: boolean; energy: number }>({
    x: 0.68,
    y: 0.48,
    active: false,
    energy: 0,
  });

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) {
      return undefined;
    }
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      return undefined;
    }

    const points = buildDeterministicField(170);
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let rafId = 0;
    let inViewport = true;
    let smoothPtrX = 0.68;
    let smoothPtrY = 0.48;

    const handleWindowPointerMove = (evt: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) {
        return;
      }
      if (
        evt.clientX >= rect.left &&
        evt.clientX <= rect.right &&
        evt.clientY >= rect.top &&
        evt.clientY <= rect.bottom
      ) {
        const nx = (evt.clientX - rect.left) / rect.width;
        const ny = (evt.clientY - rect.top) / rect.height;
        pointerRef.current.x = nx;
        pointerRef.current.y = ny;
        pointerRef.current.active = true;
        pointerRef.current.energy = Math.min(1, pointerRef.current.energy + 0.35);
      } else {
        pointerRef.current.active = false;
      }
    };

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.max(1, Math.floor(rect.width * dpr));
      canvas.height = Math.max(1, Math.floor(rect.height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const drawFrame = (timeMs: number) => {
      const width = canvas.clientWidth;
      const height = canvas.clientHeight;
      if (width <= 0 || height <= 0) {
        return;
      }

      ctx.clearRect(0, 0, width, height);
      const t = reducedMotion ? 2.4 : timeMs * 0.00034;

      // Damped pointer tracking: keeps last pointed focus smooth instead of snapping back
      const targetX = pointerRef.current.x;
      const targetY = pointerRef.current.y;
      smoothPtrX += (targetX - smoothPtrX) * 0.08;
      smoothPtrY += (targetY - smoothPtrY) * 0.08;
      pointerRef.current.energy *= 0.96;

      const sweepX = pointerRef.current.active
        ? smoothPtrX
        : reducedMotion
          ? 0.68
          : smoothPtrX * 0.35 + (((t * 0.22) % 1.2) - 0.1) * 0.65;

      const breachRatio =
        callCount > 0 ? Math.min(1, violationCount / Math.max(callCount, 1)) : 0;

      // Responsive silk harmonic bands reacting smoothly to pointer ripples
      for (let band = 0; band < 4; band += 1) {
        ctx.beginPath();
        const baseY = height * (0.24 + band * 0.17);
        const amp = 10 + band * 4.5 + breachRatio * 6;
        for (let x = 0; x <= width; x += 10) {
          const u = x / width;
          const fadeEdge = Math.sin(u * Math.PI);
          const ptrDist = Math.abs(u - smoothPtrX);
          const ptrBump =
            Math.exp(-(ptrDist * ptrDist) / 0.025) *
            (smoothPtrY - (0.24 + band * 0.17)) *
            42 *
            (0.45 + pointerRef.current.energy * 0.8);
          const dy =
            Math.sin(u * 6.4 + t * (1 + band * 0.22) + band * 1.15) * amp * fadeEdge +
            ptrBump;
          if (x === 0) {
            ctx.moveTo(x, baseY + dy);
          } else {
            ctx.lineTo(x, baseY + dy);
          }
        }
        ctx.strokeStyle =
          band === 2 && violationCount > 0
            ? "rgba(201, 42, 92, 0.12)"
            : "rgba(115, 58, 232, 0.15)";
        ctx.lineWidth = band === 1 ? 1.35 : 1.05;
        ctx.stroke();
      }

      // Luminous lavender & berry-crimson nodes with damped cursor spring physics
      for (let i = 0; i < points.length; i += 1) {
        const pt = points[i];
        const baseX = pt.nx * width;
        const drift = reducedMotion ? 0 : Math.sin(t * 1.25 + pt.phase) * 6;
        const baseY = pt.ny * height + drift;

        const dx = pt.nx - smoothPtrX;
        const dy = pt.ny - smoothPtrY;
        const distSq = dx * dx + dy * dy;
        if (!reducedMotion && distSq < 0.032 && distSq > 1e-6) {
          const dist = Math.sqrt(distSq);
          const push = (1 - dist / 0.18) * 9.5;
          pt.vx += (dx / dist) * push * 0.06;
          pt.vy += (dy / dist) * push * 0.06;
        }
        pt.vx = (pt.vx - pt.ox * 0.045) * 0.88;
        pt.vy = (pt.vy - pt.oy * 0.045) * 0.88;
        pt.ox += pt.vx;
        pt.oy += pt.vy;

        const px = baseX + pt.ox;
        const py = baseY + pt.oy;

        const sweepDist = Math.abs(pt.nx - sweepX);
        const sweepGain = Math.max(0, 1 - sweepDist / 0.18);
        const isAlertNode =
          violationCount > 0 && i % Math.max(5, Math.round(14 - breachRatio * 7)) === 0;
        const alpha = Math.min(0.68, 0.14 + sweepGain * 0.45);
        const radius = (pt.layer === 3 ? 2.1 : 1.3) + sweepGain * 0.7;

        ctx.beginPath();
        ctx.arc(px, py, radius, 0, Math.PI * 2);
        if (isAlertNode && sweepGain > 0.18) {
          ctx.fillStyle = `rgba(201, 42, 92, ${Math.min(0.66, alpha)})`;
        } else {
          ctx.fillStyle = `rgba(115, 58, 232, ${alpha})`;
        }
        ctx.fill();
      }
    };

    resize();
    drawFrame(performance.now());

    window.addEventListener("pointermove", handleWindowPointerMove, { passive: true });
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);

    const io = new IntersectionObserver(
      (entries) => {
        inViewport = entries[0]?.isIntersecting ?? true;
      },
      { threshold: 0.05 },
    );
    io.observe(canvas);

    const loop = (now: number) => {
      if (!document.hidden && inViewport && active && !reducedMotion) {
        drawFrame(now);
      }
      rafId = window.requestAnimationFrame(loop);
    };

    if (!reducedMotion && active) {
      rafId = window.requestAnimationFrame(loop);
    }

    return () => {
      window.removeEventListener("pointermove", handleWindowPointerMove);
      if (rafId) {
        window.cancelAnimationFrame(rafId);
      }
      ro.disconnect();
      io.disconnect();
    };
  }, [active, callCount, violationCount]);

  return <canvas ref={canvasRef} className="hero-signal-canvas" aria-hidden="true" />;
}
