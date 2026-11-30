import AppKit
import ImageIO
import UniformTypeIdentifiers

let size = 1024
let cs = CGColorSpaceCreateDeviceRGB()
guard let ctx = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8,
                          bytesPerRow: 0, space: cs,
                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
    print("ctx fail"); exit(1)
}

let white = CGColor(red: 1, green: 1, blue: 1, alpha: 1)

// 圆角背景 + 渐变
let bgPath = CGPath(roundedRect: CGRect(x: 40, y: 40, width: 944, height: 944),
                    cornerWidth: 210, cornerHeight: 210, transform: nil)
ctx.addPath(bgPath)
ctx.clip()
let gradient = CGGradient(colorsSpace: cs,
                          colors: [CGColor(red: 0.26, green: 0.51, blue: 0.96, alpha: 1),
                                   CGColor(red: 0.10, green: 0.26, blue: 0.72, alpha: 1)] as CFArray,
                          locations: [0, 1])!
ctx.drawLinearGradient(gradient, start: CGPoint(x: 0, y: 1024),
                       end: CGPoint(x: 1024, y: 0), options: [])

func rounded(_ rect: CGRect, _ radius: CGFloat, _ color: CGColor) {
    ctx.addPath(CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil))
    ctx.setFillColor(color)
    ctx.fillPath()
}

func monitor(x: CGFloat, y: CGFloat) {
    let w: CGFloat = 330, h: CGFloat = 240
    rounded(CGRect(x: x, y: y, width: w, height: h), 30, white)
    rounded(CGRect(x: x + 18, y: y + 18, width: w - 36, height: h - 36), 16,
            CGColor(red: 0.84, green: 0.91, blue: 1.0, alpha: 1))
    rounded(CGRect(x: x + w / 2 - 26, y: y - 54, width: 52, height: 54), 12,
            CGColor(red: 1, green: 1, blue: 1, alpha: 0.92))
    rounded(CGRect(x: x + w / 2 - 108, y: y - 82, width: 216, height: 28), 14,
            CGColor(red: 1, green: 1, blue: 1, alpha: 0.92))
}

monitor(x: 70, y: 560)
monitor(x: 624, y: 310)

func arrow(from a: CGPoint, to b: CGPoint) {
    ctx.setStrokeColor(white)
    ctx.setLineWidth(34)
    ctx.setLineCap(.round)
    ctx.move(to: a)
    ctx.addLine(to: b)
    ctx.strokePath()
    let angle = atan2(b.y - a.y, b.x - a.x)
    let len: CGFloat = 58
    let p1 = CGPoint(x: b.x - len * cos(angle - .pi / 6), y: b.y - len * sin(angle - .pi / 6))
    let p2 = CGPoint(x: b.x - len * cos(angle + .pi / 6), y: b.y - len * sin(angle + .pi / 6))
    ctx.move(to: b)
    ctx.addLine(to: p1)
    ctx.addLine(to: p2)
    ctx.closePath()
    ctx.setFillColor(white)
    ctx.fillPath()
}

arrow(from: CGPoint(x: 428, y: 660), to: CGPoint(x: 606, y: 660))
arrow(from: CGPoint(x: 606, y: 500), to: CGPoint(x: 428, y: 500))

guard let img = ctx.makeImage() else { print("image fail"); exit(1) }
let out = URL(fileURLWithPath: "icon_1024.png")
guard let dest = CGImageDestinationCreateWithURL(out as CFURL,
                                                 UTType.png.identifier as CFString, 1, nil) else {
    print("dest fail"); exit(1)
}
CGImageDestinationAddImage(dest, img, nil)
if CGImageDestinationFinalize(dest) { print("icon_1024.png written") } else { exit(1) }
